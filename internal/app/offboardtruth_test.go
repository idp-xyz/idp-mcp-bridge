package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"idp-mcp-bridge/internal/asdouble"
	"idp-mcp-bridge/internal/directory"
	"idp-mcp-bridge/internal/grants"
	"idp-mcp-bridge/internal/oauth"
	"idp-mcp-bridge/internal/reconcile"
)

// ADR-0001 D44: what an offboarding says about the third parties, by connection.

// threeServers is a bridge with a connection at each of three authorization servers: `notes` revokes, `crm` refuses every revocation with
// 503, `plain` has no revocation endpoint.
func threeServers(t *testing.T, k storeKind) *orig {
	t.Helper()
	crm, plain := asdouble.New(), asdouble.New()
	t.Cleanup(crm.Close)
	t.Cleanup(plain.Close)
	crm.CIMD, crm.Revocation, crm.RevokeStatus = true, true, 503
	plain.CIMD = true
	return newORig(t, orgOpts{store: k, mod: func(r *orig) {
		r.as.Revocation = true
		r.extra = []string{crm.Origin(), plain.Origin()}
		r.tp.PRM["authorization_servers"] = []string{r.as.Issuer(), crm.Issuer(), plain.Issuer()}
	}, yaml: func(r *orig) string {
		out := defaultYAML(r)
		for id, issuer := range map[string]string{"crm": crm.Issuer(), "plain": plain.Issuer()} {
			out += fmt.Sprintf(`
  - id: %[1]s
    title: %[1]s
    endpoint: %[2]s
    authorization:
      mode: oauth
      issuer: %[3]s
      client: {mode: cimd, document: "%[4]s/clients/%[1]s.json"}
`, id, r.tp.URL(), issuer, r.doc.URL)
		}
		return out
	}})
}

func (r *orig) must(code int, m map[string]any) {
	r.t.Helper()
	if code != 200 {
		r.t.Fatalf("%d %v", code, m)
	}
}

func (r *orig) unconfirmed(member string, connections ...string) {
	r.t.Helper()
	for _, c := range connections {
		if err := r.store.PutUnconfirmed(context.Background(), grants.Key{Tenant: "acme", Member: member, Connection: c}, time.Now()); err != nil {
			r.t.Fatal(err)
		}
	}
}

func (r *orig) unconfirmedOf(member string) string {
	r.t.Helper()
	l, err := r.store.Unconfirmed(context.Background(), "acme", member)
	if err != nil {
		r.t.Fatal(err)
	}
	return strings.Join(l, ",")
}

// offboardLines are the audit lines of the offboardings, in order.
func (r *orig) offboardLines() []map[string]any {
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(r.log.String()), "\n") {
		var x map[string]any
		if json.Unmarshal([]byte(l), &x) == nil && x["event"] == "offboard" {
			out = append(out, x)
		}
	}
	return out
}

func (r *orig) lastOffboard() map[string]any {
	r.t.Helper()
	l := r.offboardLines()
	if len(l) == 0 {
		r.t.Fatal("no audit line of an offboarding")
	}
	return l[len(l)-1]
}

// names is a list of names as JSON writes it: "null" for a missing key or a null, which is not the same as "[]".
func names(m map[string]any, key string) string { return asJSON(m[key]) }

func wantNames(t *testing.T, m map[string]any, keys [3]string, failed, notRevocable, previously string) {
	t.Helper()
	for i, want := range []string{failed, notRevocable, previously} {
		if got := names(m, keys[i]); got != want {
			t.Errorf("%s: %s, want %s", keys[i], got, want)
		}
	}
}

var (
	inAnswer = [3]string{"failed_connections", "not_revocable_connections", "previously_unconfirmed_connections"}
	inAudit  = [3]string{"failedConnections", "notRevocableConnections", "previouslyUnconfirmedConnections"}
)

func TestAnOffboardingNamesTheConnectionsThatFailedThatCannotBeRevokedAndThatWereUnconfirmedBefore(t *testing.T) {
	forStores(t, func(t *testing.T, k storeKind) {
		r := threeServers(t, k)
		for _, c := range []string{"notes", "crm", "plain"} {
			r.must(r.connectAs("acme", "bob", c))
		}
		// a grant of a connection that is no longer in the file
		if err := r.store.Put(context.Background(), grants.Grant{Key: grants.Key{Tenant: "acme", Member: "bob", Connection: "gone"}, SealedAccess: []byte("x"), Issuer: "https://gone.example.com", CreatedAt: time.Now(), RefreshedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		r.unconfirmed("bob", "old2", "old1")
		r.unconfirmed("alice", "old1")
		rt := r.as.RefreshTokenOf("bob")

		code, m := r.offboard("svc:lifecycle", offboardBody("acme", "bob", "user_deleted"))
		if code != 200 || m["grants_removed"] != float64(4) || m["revocations_failed"] != float64(2) {
			t.Fatalf("%d %v", code, m)
		}
		wantNames(t, m, inAnswer, `["crm"]`, `["gone","plain"]`, `["old1","old2"]`)
		line := r.lastOffboard()
		wantNames(t, line, inAudit, `["crm"]`, `["gone","plain"]`, `["old1","old2"]`)
		if line["stopped"] != false {
			t.Errorf("stopped: %v", line["stopped"])
		}
		if !r.as.Revoked(rt) {
			t.Error("the connection that is on no list was not revoked")
		}
		if left := r.unconfirmedOf("bob"); left != "" {
			t.Errorf("bob's unconfirmed revocations are left: %s", left)
		}
		if left := r.unconfirmedOf("alice"); left != "old1" {
			t.Errorf("alice's went with bob's: %q", left)
		}
		if want := `idp_bridge_offboard_not_revocable_total{reason="user_deleted"} 2`; !strings.Contains(r.metricsText(), want) {
			t.Errorf("no %q in\n%s", want, r.metricsText())
		}
		if strings.Contains(asJSON(m), "bob") || strings.Contains(asJSON(line), "bob") || strings.Contains(asJSON(line), "http") {
			t.Errorf("more than names of connections: %v %v", m, line)
		}
		r.noSecretsAnywhere()

		// again: nothing to do, and the lists are empty arrays
		_, m = r.offboard("svc:lifecycle", offboardBody("acme", "bob", "user_deleted"))
		wantNames(t, m, inAnswer, `[]`, `[]`, `[]`)
		wantNames(t, r.lastOffboard(), inAudit, `[]`, `[]`, `[]`)
		if left := r.unconfirmedOf("bob"); left != "" {
			t.Errorf("the failed revocation of a member who left was recorded: %s", left) // D41: nobody will read it
		}
	})
}

// A token is shown to the server that issued it and to no other (D35): after the connection's issuer changed, the grant cannot be revoked,
// and an answer of the new server ("200", for a token it does not know, RFC 7009 section 2.2) would not mean that it was.
func TestAGrantOfAnIssuerThatIsNoLongerTheConnectionsIsNotRevocableAndItsTokensAreNotSentToTheNewOne(t *testing.T) {
	r := newORig(t, orgOpts{})
	r.as.Revocation = true
	r.must(r.connect("bob"))
	g, err := r.store.Get(context.Background(), bobKey)
	if err != nil {
		t.Fatal(err)
	}
	g.Issuer = "https://before.example.com"
	_ = r.store.Put(context.Background(), g)
	_, m := r.offboard("svc:lifecycle", offboardBody("acme", "bob", "user_deleted"))
	wantNames(t, m, inAnswer, `[]`, `["notes"]`, `[]`)
	if n := len(r.as.Requests("/revoke")); n != 0 || m["grants_removed"] != float64(1) {
		t.Fatalf("%d revocations at a server that did not issue the tokens; %v", n, m)
	}
}

// The same for a member who disconnects: the token stays away from the new server, and the member, who is still here to read it, is told in the
// list that the revocation was not confirmed (ADR-0001 D44).
func TestDisconnectingAGrantOfAFormerIssuerSendsNoTokenToTheNewOneAndTellsTheMember(t *testing.T) {
	forStores(t, func(t *testing.T, k storeKind) {
		r := newORig(t, orgOpts{store: k})
		r.as.Revocation = true
		r.must(r.connect("bob"))
		g, err := r.store.Get(context.Background(), bobKey)
		if err != nil {
			t.Fatal(err)
		}
		g.Issuer = "https://before.example.com"
		if err := r.store.Put(context.Background(), g); err != nil {
			t.Fatal(err)
		}
		if code, m := r.callAPI("DELETE", "/notes/grant", "bob", ""); code != 204 {
			t.Fatalf("%d %v", code, m)
		}
		if n := len(r.as.Requests("/revoke")); n != 0 {
			t.Errorf("%d revocations at a server that did not issue the tokens", n)
		}
		if _, err := r.store.Get(context.Background(), bobKey); !errors.Is(err, grants.ErrNotFound) {
			t.Errorf("the grant is still there: %v", err)
		}
		_, l := r.callAPI("GET", "", "bob", "")
		if e := l["connections"].([]any)[0].(map[string]any); e["status"] != "not_connected" || e["reason"] != "revocation_unconfirmed" {
			t.Errorf("%v", e)
		}
	})
}

// brokenStore fails one operation, as a database that goes away in the middle does.
type brokenStore struct {
	grants.Store
	at string
}

var errStore = errors.New("the database went away")

func (b brokenStore) Delete(ctx context.Context, k grants.Key) error {
	if b.at == "delete "+k.Connection {
		return errStore
	}
	return b.Store.Delete(ctx, k)
}

func (b brokenStore) ForMember(ctx context.Context, tenant, member string) ([]grants.Grant, error) {
	if b.at == "read" {
		return nil, errStore
	}
	return b.Store.ForMember(ctx, tenant, member)
}

func (b brokenStore) DeleteMemberStates(ctx context.Context, tenant, member string) (int, error) {
	if b.at == "states" {
		return 0, errStore
	}
	return b.Store.DeleteMemberStates(ctx, tenant, member)
}

func (b brokenStore) MarkAuthorizerLeft(ctx context.Context, by string) (int, error) {
	if b.at == "mark" {
		return 0, errStore
	}
	return b.Store.MarkAuthorizerLeft(ctx, by)
}

func (b brokenStore) ClearUnconfirmed(ctx context.Context, k grants.Key) error {
	if b.at == "unconfirmed" {
		return errStore
	}
	return b.Store.ClearUnconfirmed(ctx, k)
}

func TestAnOffboardingThatStopsOnAStoreErrorStillWritesWhatItHadDone(t *testing.T) {
	for _, c := range []struct {
		at                           string
		grants                       float64
		failed, notRevocable, before string
	}{
		{"read", 0, `[]`, `[]`, `[]`},
		{"delete notes", 1, `["crm"]`, `[]`, `["old1"]`}, // crm is before notes, and is gone from the store: only this line knows its name
		{"delete crm", 0, `["crm"]`, `[]`, `["old1"]`},   // the revocation was tried and failed; the grant is still there
		{"states", 3, `["crm"]`, `["plain"]`, `["old1"]`},
		{"mark", 3, `["crm"]`, `["plain"]`, `["old1"]`},
		{"unconfirmed", 3, `["crm"]`, `["plain"]`, `["old1"]`},
	} {
		t.Run(c.at, func(t *testing.T) {
			r := threeServers(t, storeKinds()[0])
			for _, conn := range []string{"notes", "crm", "plain"} {
				r.must(r.connectAs("acme", "bob", conn))
			}
			r.unconfirmed("bob", "old1")
			r.svc.Store = brokenStore{r.store, c.at}
			if code, m := r.offboard("svc:lifecycle", offboardBody("acme", "bob", "user_disabled")); code != 500 || m["failed_connections"] != nil {
				t.Fatalf("%d %v", code, m)
			}
			line := r.lastOffboard()
			wantNames(t, line, inAudit, c.failed, c.notRevocable, c.before)
			if line["stopped"] != true || line["grants"] != c.grants || line["reason"] != "user_disabled" || strings.Contains(asJSON(line), errStore.Error()) {
				t.Errorf("%v", line)
			}
			if strings.Contains(r.metricsText(), "idp_bridge_offboard_total") {
				t.Error("an offboarding that stopped was counted as done")
			}
			// the database is back: the same call finishes, and what the store still has is reported again
			r.svc.Store = r.store
			code, m := r.offboard("svc:lifecycle", offboardBody("acme", "bob", "user_disabled"))
			if code != 200 || names(m, "previously_unconfirmed_connections") != `["old1"]` || r.unconfirmedOf("bob") != "" || r.lastOffboard()["stopped"] != false {
				t.Fatalf("%d %v", code, m)
			}
		})
	}
}

// Withdrawing one connection is not a departure: the members are still here to read that a revocation was not confirmed.
func TestRevokingAConnectionLeavesTheUnconfirmedRevocationsAlone(t *testing.T) {
	forStores(t, func(t *testing.T, k storeKind) {
		r := newORig(t, orgOpts{store: k})
		r.must(r.connect("alice"))
		r.unconfirmed("bob", "notes", "old1")
		if _, err := r.svc.RevokeConnection(context.Background(), "notes"); err != nil {
			t.Fatal(err)
		}
		if _, err := r.svc.Offboard(context.Background(), oauth.OffboardRequest{Tenant: "acme", Member: "bob", Connection: "notes", Reason: oauth.ReasonOperator, Source: "command"}); err != nil {
			t.Fatal(err)
		}
		if left := r.unconfirmedOf("bob"); left != "notes,old1" {
			t.Fatalf("%q", left)
		}
		wantNames(t, r.lastOffboard(), inAudit, `[]`, `[]`, `[]`)
	})
}

type bobGone struct{}

func (bobGone) Lookup(_ context.Context, _, member string) (directory.Status, error) {
	if member == "bob" {
		return directory.Disabled, nil
	}
	return directory.Present, nil
}

func TestTheReconciliationOffboardsAMemberWhoHasNothingButUnconfirmedRevocations(t *testing.T) {
	forStores(t, func(t *testing.T, k storeKind) {
		r := newORig(t, orgOpts{store: k})
		r.must(r.connect("alice"))
		r.unconfirmed("bob", "notes")
		r.unconfirmed("carol", "notes")
		rc := &reconcile.Reconciler{Store: r.store, Dir: bobGone{}, Off: r.svc, Log: slog.New(slog.NewJSONHandler(r.log, nil)), Counters: r.met}
		rep, err := rc.Round(context.Background(), false)
		if err != nil || rep.Members != 3 || rep.Offboarded != 1 {
			t.Fatalf("%+v %v", rep, err)
		}
		if r.unconfirmedOf("bob") != "" || r.unconfirmedOf("carol") != "notes" {
			t.Fatalf("bob %q, carol %q", r.unconfirmedOf("bob"), r.unconfirmedOf("carol"))
		}
		line := r.lastOffboard()
		wantNames(t, line, inAudit, `[]`, `[]`, `["notes"]`)
		if line["source"] != "reconcile" {
			t.Fatalf("%v", line)
		}
		if rep, _ = rc.Round(context.Background(), false); rep.Members != 2 {
			t.Fatalf("bob is still walked: %+v", rep)
		}
	})
}
