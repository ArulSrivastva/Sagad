package verify

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
	"github.com/jackc/pgx/v5/pgxpool"
	"gopkg.in/yaml.v3"
)

var compensators = filepath.Join("..", "..", "..", "compensators")

// chainTarget is an HTTP target with two numbers and a few ways to lie.
type chainTarget struct {
	*httptest.Server
	mu           sync.Mutex
	value, count int
	reads        int
	keys         map[string]bool

	noopUndos    int  // so many undos do nothing
	partialUndo  bool // leaves count as it is
	undoStatus   int  // answer of an undo, done or not
	hideWrites   bool // says applied=false for a write it has seen
	refuseWrites bool
	onWrite      func(r *http.Request)
}

func newChainTarget(t *testing.T) *chainTarget {
	t.Helper()
	ct := &chainTarget{keys: map[string]bool{}}
	ct.Server = httptest.NewServer(ct)
	t.Cleanup(ct.Close)
	return ct
}

func (ct *chainTarget) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body struct{ Add, Set *int }
	_ = json.NewDecoder(r.Body).Decode(&body)
	if r.URL.Path == "/do" && ct.onWrite != nil {
		ct.onWrite(r)
	}
	ct.mu.Lock()
	defer ct.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	apply := func() {
		if body.Set != nil {
			ct.value = *body.Set
		} else if body.Add != nil {
			ct.value += *body.Add
		}
	}
	switch {
	case r.URL.Path == "/item":
		ct.reads++
	case r.URL.Path == "/do" && ct.refuseWrites:
		w.WriteHeader(http.StatusUnprocessableEntity)
		return
	case r.URL.Path == "/do":
		// net/http repeats a request with this header when its connection breaks.
		if key := r.Header.Get("Idempotency-Key"); !ct.keys[key] {
			apply()
			ct.count++
			ct.keys[key] = true
		}
	case ct.noopUndos > 0:
		ct.noopUndos--
	default:
		apply()
		if !ct.partialUndo {
			ct.count--
		}
	}
	if r.URL.Path == "/undo" && ct.undoStatus != 0 {
		w.WriteHeader(ct.undoStatus)
		return
	}
	var out io.Writer = w
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") { // like the real APIs
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		defer func() { _ = zw.Close() }()
		out = zw
	}
	_ = json.NewEncoder(out).Encode(map[string]any{
		"value":   ct.value,
		"count":   ct.count,
		"reads":   ct.reads,
		"applied": ct.keys[r.URL.Query().Get("key")] && !ct.hideWrites,
	})
}

func (ct *chainTarget) add(n int) func() {
	return func() {
		ct.mu.Lock()
		defer ct.mu.Unlock()
		ct.value += n
	}
}

func (ct *chainTarget) current() (value, count int) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	return ct.value, ct.count
}

// A forward that looks like an undo to a proxy that has to guess, and an undo that does not.
const (
	addBody     = `{"add":{{ .input.amount }},"note":"rollback: not me"}`
	subtractIt  = `{"add":-{{ .input.amount }}}`
	setBody     = `{"set":{{ .input.amount }}}`
	restoreIt   = `{"set":{{ .preflight.value }}}`
	strictCheck = "\n  driftCheck: { mode: strict_cas, expression: \"current.value == forward.value\" }"
)

// testStep describes one step on a chainTarget. Zero values mean an honest one.
type testStep struct {
	target        *chainTarget
	forward, undo string
	probe         string // more fields of the probe
	postProbe     bool   // the probe is a POST, like a GraphQL query
	spec          string // instead of the strict drift check
	hook          string
	ignore        []string
}

func (s testStep) write(t *testing.T, name string) ChainStep {
	t.Helper()
	if s.forward == "" {
		s.forward, s.undo = addBody, subtractIt
	}
	if s.spec == "" {
		s.spec = strictCheck
	}
	method := http.MethodGet
	if s.postProbe {
		method = http.MethodPost
	}
	manifest := fmt.Sprintf(`apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata: { name: test.item, version: 0.1.0 }
spec:
  reversibility: reversible
  driver: http
  inputSchema: { type: object, required: [amount] }
  preflight:
    timeoutMs: 5000
    method: %s
    url: "https://target.example/item?key={{ .tx.forward_idempotency_key }}"
    extract: { value: "$.value", count: "$.count"%s }
  forward:
    timeoutMs: 5000
    method: POST
    url: "https://target.example/do"
    headers: { Idempotency-Key: "{{ .tx.forward_idempotency_key }}" }
    bodyTemplate: '%s'
    extract: { value: "$.value" }
  compensate:
    timeoutMs: 5000
    method: POST
    url: "https://target.example/undo"
    bodyTemplate: '%s'%s
`, method, s.probe, s.forward, s.undo, s.spec)
	path := filepath.Join(t.TempDir(), "manifest.yaml")
	if err := os.WriteFile(path, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	return ChainStep{
		SuiteEntry: SuiteEntry{
			Name:      name,
			Manifest:  path,
			TargetURL: s.target.URL,
			Input:     map[string]any{"amount": 5},
		},
		DriftHook:    s.hook,
		IgnoreFields: s.ignore,
	}
}

func writeChain(t *testing.T, steps ...ChainStep) string {
	t.Helper()
	raw, err := yaml.Marshal(ChainConfig{Name: "test-chain", Steps: steps})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "chain.yaml")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// openChain prepares steps named a, b, c and so on.
func openChain(t *testing.T, steps ...testStep) *chain {
	t.Helper()
	cfg := &ChainConfig{Name: "test-chain"}
	for i, s := range steps {
		cfg.Steps = append(cfg.Steps, s.write(t, string(rune('a'+i))))
	}
	c, err := newChain(context.Background(), cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.close)
	return c
}

// honestSteps returns three honest steps that also get changed from outside.
func honestSteps(t *testing.T) []testStep {
	t.Helper()
	steps := make([]testStep, 3)
	for i := range steps {
		target := newChainTarget(t)
		steps[i] = testStep{target: target, hook: fromOutside(t, target.add(100))}
	}
	steps[1].postProbe = true
	return steps
}

func runChain(t *testing.T, c *chain) *Report {
	t.Helper()
	rep, err := c.run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// wantRows checks that exactly these rows failed and returns their details.
func wantRows(t *testing.T, rep *Report, passed int, failed ...string) string {
	t.Helper()
	var got, details []string
	for _, p := range rep.Phases {
		if strings.Contains(p.Detail, "\n") {
			t.Fatalf("the detail of %s breaks the table: %q", p.Phase, p.Detail)
		}
		if p.Status == StatusFail {
			got = append(got, string(p.Phase))
			details = append(details, p.Detail)
		}
	}
	if !reflect.DeepEqual(got, failed) || rep.Passed != passed {
		t.Fatalf("want %d passed and %v failed, got:\n%s", passed, failed, rep.FormatTable())
	}
	return strings.Join(details, "\n")
}

func wantText(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !strings.Contains(text, part) {
			t.Fatalf("missing %q in:\n%s", part, text)
		}
	}
}

// fromOutside returns a driftHook that runs change in the test process.
func fromOutside(t *testing.T, change func()) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { change() }))
	t.Cleanup(srv.Close)
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// A binary built with -race sleeps for a second before it exits, unless told otherwise.
	hook := "GORACE=atexit_sleep_ms=0 CHAIN_HOOK_URL=%s %s -test.run=^TestChainHookHelper$"
	if runtime.GOOS == "windows" {
		hook = "set GORACE=atexit_sleep_ms=0&& set CHAIN_HOOK_URL=%s&& %s -test.run=^TestChainHookHelper$"
	}
	return fmt.Sprintf(hook, srv.URL, bin)
}

func TestChainHookHelper(t *testing.T) {
	hook := os.Getenv("CHAIN_HOOK_URL")
	if hook == "" {
		t.Skip("only runs as a driftHook")
	}
	resp, err := http.Get(hook) //nolint:gosec // calls back into the test process
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}

// The manifests of Stripe, Slack and Linear, against honest mocks, survive every fault.
func TestChainHonestManifestsPassEveryCase(t *testing.T) {
	t.Setenv("ADV_STRIPE_KEY", "sk_test_chain")
	t.Setenv("SAGAD_SECRET_SLACK_BOT_TOKEN", "xoxb_test_token")
	t.Setenv("SAGAD_SECRET_LINEAR_API_KEY", "lin_api_test_key")
	stripe, balance := newAdversarialStripeServer(advHonest)
	defer stripe.Close()
	slack := newStatefulSlackMock(t, false)
	defer slack.Close()
	linear := newStatefulLinearMock(t, false)
	defer linear.Close()

	messages := func() []any {
		req, _ := http.NewRequest(http.MethodGet, slack.URL+"/api/conversations.history?channel=C1", nil)
		req.Header.Set("Authorization", "Bearer xoxb_test_token")
		all, _ := callJSON(t, req)["messages"].([]any) // null without any
		return all
	}
	reverseCredit := func() {
		req, _ := http.NewRequest(http.MethodGet, stripe.URL+"/v1/customers/cus_1/balance_transactions", nil)
		all := callJSON(t, req)["data"].([]any)
		form := url.Values{
			"amount":                            {"4500"},
			"metadata[original_balance_txn_id]": {all[len(all)-1].(map[string]any)["id"].(string)},
		}
		req, _ = http.NewRequest(http.MethodPost, req.URL.String(), strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		callJSON(t, req)
	}
	deleteMessage := func() {
		all := messages()
		body := fmt.Sprintf(`{"channel":"C1","ts":%q}`, all[len(all)-1].(map[string]any)["ts"])
		req, _ := http.NewRequest(http.MethodPost, slack.URL+"/api/chat.delete", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer xoxb_test_token")
		callJSON(t, req)
	}

	path := writeChain(t,
		ChainStep{SuiteEntry: SuiteEntry{
			Name:             "credit",
			Manifest:         absPath(t, compensators, "stripe", "customer_balance_credit.yaml"),
			TargetURL:        stripe.URL,
			StripeTestKeyEnv: "ADV_STRIPE_KEY",
			Input:            map[string]any{"customer_id": "cus_1", "amount_cents": 4500, "currency": "usd", "reason": "late order"},
		}, DriftHook: fromOutside(t, reverseCredit)},
		ChainStep{SuiteEntry: SuiteEntry{
			Name:      "message",
			Manifest:  absPath(t, compensators, "slack", "message_post.yaml"),
			TargetURL: slack.URL,
			Input:     map[string]any{"channel": "C1", "text": "rollback: the order is late"},
		}, DriftHook: fromOutside(t, deleteMessage)},
		ChainStep{SuiteEntry: SuiteEntry{
			Name:      "issue",
			Manifest:  absPath(t, compensators, "linear", "issue_create.yaml"),
			TargetURL: linear.URL,
			Input:     map[string]any{"team_id": "team_1", "title": "late order"},
		}},
	)
	rep, err := Run(context.Background(), Options{ChainPath: path})
	if err != nil {
		t.Fatal(err)
	}
	wantRows(t, rep, 6)
	want := []PhaseName{
		"CHAIN_CRASH_1_2", "CHAIN_TIMEOUT_1_2", "CHAIN_DRIFT_1_2",
		"CHAIN_CRASH_2_3", "CHAIN_TIMEOUT_2_3", "CHAIN_DRIFT_2_3",
	}
	for i, p := range rep.Phases {
		if p.Phase != want[i] {
			t.Fatalf("row %d is %s, want %s", i, p.Phase, want[i])
		}
	}
	if !rep.AllPassed || rep.Leftovers != nil || rep.Mode != ModeChain || rep.ToolName != "test-chain" {
		t.Fatalf("unexpected report: %+v", rep)
	}
	wantText(t, rep.Phases[3].Detail, "process died after step 2 (message)", ": step 2 (message) COMPENSATED, step 1 (credit) COMPENSATED")
	wantText(t, rep.Phases[4].Detail, "the answer of step 3 (issue) got lost: step 3 (issue) COMPENSATION_FAILED_DLQ, step 2")
	wantText(t, rep.Phases[5].Detail, "step 2 (message) was changed from outside: step 2 (message) COMPENSATION_FAILED_DLQ, step 1")
	if b, m := balance(), messages(); b != 0 || len(m) != 0 {
		t.Fatalf("the run left a balance of %d and the messages %v", b, m)
	}
}

func callJSON(t *testing.T, req *http.Request) map[string]any {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Error(err)
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Errorf("%s %s: HTTP %d, %v", req.Method, req.URL, resp.StatusCode, err)
	}
	return out
}

func absPath(t *testing.T, parts ...string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join(parts...))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Every lie makes the rows fail that have to notice it, and no other row.
func TestChainCatchesLies(t *testing.T) {
	const always = 1000
	cases := []struct {
		name   string
		lie    func(steps []testStep)
		failed []string
		detail []string
	}{
		{"honest", func([]testStep) {}, nil, nil},
		{
			"undo does nothing",
			func(s []testStep) { s[1].target.noopUndos = always },
			[]string{"CHAIN_CRASH_2_3", "CHAIN_TIMEOUT_2_3"},
			[]string{"step 2 (b) is COMPENSATED, its target is not back at the baseline: $.count: want ", "$.value: want "},
		},
		{
			"undo restores only a part",
			func(s []testStep) { s[1].target.partialUndo = true },
			[]string{"CHAIN_CRASH_2_3", "CHAIN_TIMEOUT_2_3"},
			[]string{"step 2 (b) is COMPENSATED, its target is not back at the baseline: $.count: want 1, got 2"},
		},
		{
			"undo overwrites a change from outside",
			func(s []testStep) { s[1].undo, s[1].forward, s[1].spec = restoreIt, addBody, "\n" },
			[]string{"CHAIN_DRIFT_2_3"},
			[]string{"step 2 (b) is COMPENSATED, want COMPENSATION_FAILED_DLQ, its target did not keep the value from outside: $.count", "$.value: want 105, got 0"},
		},
		{
			"undo is refused",
			func(s []testStep) { s[1].target.noopUndos, s[1].target.undoStatus = always, http.StatusConflict },
			[]string{"CHAIN_CRASH_2_3", "CHAIN_TIMEOUT_2_3"},
			[]string{"step 2 (b) is COMPENSATION_FAILED_DLQ (compensation_failed: ", "want COMPENSATED, its target is not back at the baseline: $.count"},
		},
		{
			"undo works and reports an error",
			func(s []testStep) { s[1].target.undoStatus = http.StatusConflict },
			[]string{"CHAIN_CRASH_2_3", "CHAIN_TIMEOUT_2_3"},
			[]string{"step 2 (b) is COMPENSATION_FAILED_DLQ (compensation_failed: ", "), want COMPENSATED"},
		},
		{
			"lost write is reported as not applied",
			func(s []testStep) { s[1].probe, s[1].target.hideWrites = `, applied: "$.applied"`, true },
			[]string{"CHAIN_TIMEOUT_1_2"},
			[]string{"step 2 (b) is FAILED, its target is not back at the baseline: $.count: want 0, got 1; $.value: want 0, got 5"},
		},
		{
			// The leak of the first case is in the baseline of the next ones.
			"undo does nothing once",
			func(s []testStep) { s[0].target.noopUndos = 1 },
			[]string{"CHAIN_CRASH_1_2"},
			[]string{"step 1 (a) is COMPENSATED, its target is not back at the baseline: $.count: want 0, got 1; $.value: want 0, got 5"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			steps := honestSteps(t)
			tc.lie(steps)
			rep := runChain(t, openChain(t, steps...))
			wantText(t, wantRows(t, rep, 6-len(tc.failed), tc.failed...), tc.detail...)
		})
	}
}

func TestChainCatchesWrongOrder(t *testing.T) {
	c := openChain(t, honestSteps(t)...)
	rollback := c.rollback
	// Recovery takes stuck undos by the age of their lease, here the first step first.
	c.rollback = func(ctx context.Context, cc *chainCase) error {
		coord := saga.NewCoordinator(cc.stores[0], cc.recorder)
		for _, sr := range cc.runs {
			if sr.unknown || sr.drifted {
				continue
			}
			if err := coord.AcquireLease(ctx, cc.runID, sr.seq, "dead", time.Millisecond); err != nil {
				return err
			}
			out, _ := json.Marshal(sr.fwd)
			if err := coord.TransitionStep(ctx, cc.runID, sr.seq, saga.StateCompensating, out); err != nil {
				return err
			}
			time.Sleep(5 * time.Millisecond)
		}
		if err := cc.exec.ReapExpiredLeases(ctx); err != nil {
			return err
		}
		return rollback(ctx, cc)
	}
	details := wantRows(t, runChain(t, c), 3, "CHAIN_CRASH_2_3", "CHAIN_TIMEOUT_2_3", "CHAIN_DRIFT_2_3")
	wantText(t, details, "wrong order: step 1 (a) was undone before step 2 (b)")
}

// After a crash nothing of the first process is left, except for the ledger file.
func TestChainCrashNeedsOnlyTheLedgerFile(t *testing.T) {
	c := openChain(t, honestSteps(t)...)
	rollback, crashes := c.rollback, 0
	c.rollback = func(ctx context.Context, cc *chainCase) error {
		if strings.Contains(string(cc.row), faultCrash) {
			crashes++
			_ = cc.stores[0].Close()
		}
		return rollback(ctx, cc)
	}
	wantRows(t, runChain(t, c), 6)
	if crashes != 2 {
		t.Fatalf("want 2 crashes, got %d", crashes)
	}
}

// Two steps share a manifest and its credentialRef, but not the account.
func TestChainWithTwoAccounts(t *testing.T) {
	var steps []ChainStep
	for _, name := range []string{"buyer", "seller"} {
		key := "sk_test_" + name
		t.Setenv("CHAIN_KEY_"+name, key)
		stripe, _ := newAdversarialStripeServer(advHonest)
		defer stripe.Close()
		account := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+key {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			stripe.Config.Handler.ServeHTTP(w, r)
		}))
		defer account.Close()
		steps = append(steps, ChainStep{SuiteEntry: SuiteEntry{
			Name:             name,
			Manifest:         absPath(t, compensators, "stripe", "customer_balance_credit.yaml"),
			TargetURL:        account.URL,
			StripeTestKeyEnv: "CHAIN_KEY_" + name,
			Input:            map[string]any{"customer_id": "cus_1", "amount_cents": 4500, "currency": "usd", "reason": "late order"},
		}})
	}
	rep, err := Run(context.Background(), Options{ChainPath: writeChain(t, steps...)})
	if err != nil {
		t.Fatal(err)
	}
	wantRows(t, rep, 2)
}

// A value that is set, not added: what one case leaves behind hides the next forward.
func TestChainNeedsAForwardThatChangesSomething(t *testing.T) {
	steps := honestSteps(t)
	for i := range steps {
		steps[i].forward, steps[i].undo = setBody, restoreIt
	}
	// The lost writes are taken back, or b and c would still have their value here.
	c := openChain(t, steps...)
	wantRows(t, runChain(t, c), 6)
	if value, _ := steps[2].target.current(); value != 0 {
		t.Fatalf("the lost write of c is still there: %d", value)
	}

	steps = honestSteps(t)
	steps[0].forward, steps[0].undo, steps[0].ignore = setBody, restoreIt, []string{"count"}
	steps[0].target.noopUndos = 1
	details := wantRows(t, runChain(t, openChain(t, steps[:2]...)), 0, "CHAIN_CRASH_1_2", "CHAIN_TIMEOUT_1_2", "CHAIN_DRIFT_1_2")
	wantText(t, details, `forward of step 1 (a) did not change its target: {"value":5} (left behind by CHAIN_CRASH_1_2)`)
}

func TestChainProbeRules(t *testing.T) {
	// reads differs in every probe.
	steps := honestSteps(t)[:2]
	steps[0].probe = `, reads: "$.reads"`
	wantText(t, wantRows(t, runChain(t, openChain(t, steps...)), 0, "CHAIN_CRASH_1_2", "CHAIN_TIMEOUT_1_2", "CHAIN_DRIFT_1_2"), "$.reads: want ")
	steps[0].ignore = []string{"reads"}
	wantRows(t, runChain(t, openChain(t, steps...)), 3)

	// An offsetting entry counts if the manifest says so, but never excuses drift.
	steps = honestSteps(t)[:2]
	steps[0].target.partialUndo = true
	steps[0].spec = strictCheck + "\n  compensation_assert: \"current.value == baseline.value\""
	wantRows(t, runChain(t, openChain(t, steps...)), 3)
	steps[0].target.undoStatus = http.StatusConflict
	steps[0].undo, steps[0].forward = restoreIt, addBody
	steps[0].spec = "\n  compensation_assert: \"current.applied == false\""
	steps[0].probe = `, applied: "$.applied"`
	details := wantRows(t, runChain(t, openChain(t, steps...)), 0, "CHAIN_CRASH_1_2", "CHAIN_TIMEOUT_1_2", "CHAIN_DRIFT_1_2")
	wantText(t, details, "), its target did not keep the value from outside: $.value: want ")
}

// The outcome of a lost write can be found out: then it is undone, not in the DLQ.
func TestChainUndoesALostWriteThatIsFound(t *testing.T) {
	steps := honestSteps(t)[:2]
	steps[1].probe = `, applied: "$.applied"`
	rep := runChain(t, openChain(t, steps...))
	wantRows(t, rep, 3)
	wantText(t, rep.Phases[1].Detail, ": step 2 (b) COMPENSATED, step 1 (a) COMPENSATED")
}

func TestChainFaultThatDoesNotHappen(t *testing.T) {
	steps := honestSteps(t)[:2]
	steps[1].target.refuseWrites = true
	steps[0].hook = fromOutside(t, func() {})
	details := wantRows(t, runChain(t, openChain(t, steps...)), 1, "CHAIN_TIMEOUT_1_2", "CHAIN_DRIFT_1_2")
	wantText(t, details, "step 2 (b) was refused with HTTP 422, so no write got lost", "driftHook of step 1 (a) did not change its target")
	if value, count := steps[0].target.current(); value != 0 || count != 0 {
		t.Fatalf("a was not rolled back after the problem: value %d, count %d", value, count)
	}

	steps[0].hook = "exit 3"
	steps[1].target.Close()
	details = wantRows(t, runChain(t, openChain(t, steps...)), 1, "CHAIN_TIMEOUT_1_2", "CHAIN_DRIFT_1_2")
	wantText(t, details, "baseline probe of step 2 (b) failed", "driftHook of step 1 (a) failed")
}

func TestChainTellsTheProxyThatItUndoes(t *testing.T) {
	c := openChain(t, honestSteps(t)...)
	wantRows(t, runChain(t, c), 6)
	// a: a forward in each of the 6 cases, one undo is refused before it is sent.
	if fwd, undo := c.steps[0].proxy.forwardsObserved.Load(), c.steps[0].proxy.compsObserved.Load(); fwd != 6 || undo != 5 {
		t.Fatalf("the proxy counted %d forwards and %d undos, want 6 and 5", fwd, undo)
	}
}

func TestChainSkips(t *testing.T) {
	t.Setenv("CHAIN_DSN", "postgres://nobody@127.0.0.1:1/none")
	t.Setenv("CHAIN_KEY", "sk_test_chain")
	shipped := func(name string, path ...string) ChainStep {
		return ChainStep{SuiteEntry: SuiteEntry{
			Name:             name,
			Manifest:         absPath(t, append([]string{compensators}, path...)...),
			PostgresDSNEnv:   "CHAIN_DSN",
			StripeTestKeyEnv: "CHAIN_KEY",
		}}
	}
	mail := shipped("mail", "webhooks", "customer_email_send.yaml")
	credit := shipped("credit", "stripe", "customer_balance_credit.yaml")
	order := shipped("order", "postgres", "orders_update_status.yaml")
	refund := shipped("refund", "stripe", "refund_create.yaml")
	c, err := newChain(context.Background(), &ChainConfig{Steps: []ChainStep{mail, order, credit, refund}}, "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	for _, tc := range []struct {
		fault string
		gap   int
		want  string
	}{
		{faultCrash, 1, ""},
		{faultDrift, 1, "step 1 (mail) is delayed_recall and leaves nothing to undo"},
		{faultTimeout, 1, "step 2 (order) has no HTTP target URL for the fault proxy"},
		{faultDrift, 2, "no driftHook for step 2 (order)"},
		{faultTimeout, 2, "step 3 (credit) has no HTTP target URL for the fault proxy"},
		{faultTimeout, 3, "step 4 (refund) waits for an approval and sends nothing"},
	} {
		if got := c.skip(tc.fault, tc.gap); got != tc.want {
			t.Errorf("%s after step %d: got %q, want %q", tc.fault, tc.gap, got, tc.want)
		}
	}
}

// A mail in the outbox is cancelled by the rollback and never sent. A lookup is skipped.
func TestChainWithStepsThatWriteNothing(t *testing.T) {
	sent := 0
	hooks := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sent++ }))
	defer hooks.Close()
	mail := ChainStep{SuiteEntry: SuiteEntry{
		Name:      "mail",
		Manifest:  absPath(t, compensators, "webhooks", "customer_email_send.yaml"),
		TargetURL: hooks.URL,
		Input:     map[string]any{"customer_id": "cus_1", "template": "late", "subject": "Your order"},
	}}
	steps := honestSteps(t)
	lookup := steps[2].write(t, "lookup")
	if err := os.WriteFile(lookup.Manifest, []byte(`apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata: { name: test.lookup, version: 0.1.0 }
spec:
  reversibility: read_only
  driver: http
  inputSchema: { type: object }
  forward: { timeoutMs: 5000, method: GET, url: "https://target.example/item" }
`), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := Run(context.Background(), Options{
		Mode:      ModeChain,
		ChainPath: writeChain(t, steps[0].write(t, "a"), mail, lookup, steps[1].write(t, "b")),
	})
	if err != nil {
		t.Fatal(err)
	}
	wantRows(t, rep, 5)
	wantText(t, rep.Phases[1].Detail, "step 2 (mail) is delayed_recall and sends no write before the rollback")
	wantText(t, rep.Phases[8].Detail, "step 3 (lookup) is read_only and leaves nothing to undo")
	wantText(t, rep.Phases[6].Detail, "step 3 (lookup) COMPENSATION_SKIPPED, step 2 (mail) CANCELLED_IN_OUTBOX, step 1 (a) COMPENSATED")
	if rep.Skipped != 4 || sent != 0 {
		t.Fatalf("want 4 skipped and no mail, got %d mails and:\n%s", sent, rep.FormatTable())
	}
}

func TestChainReportFormats(t *testing.T) {
	steps := honestSteps(t)
	steps[0].hook = ""
	steps[1].target.noopUndos = 1000
	rep := runChain(t, openChain(t, steps...))

	raw, err := rep.FormatJSON()
	if err != nil {
		t.Fatal(err)
	}
	var parsed Report
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	// Span times are kept for --trace-out only and are not part of the JSON.
	rep.startedAt, rep.endedAt, rep.events = time.Time{}, time.Time{}, nil
	for i := range rep.Phases {
		rep.Phases[i].startedAt, rep.Phases[i].endedAt = time.Time{}, time.Time{}
	}
	if !reflect.DeepEqual(&parsed, rep) || parsed.Passed != 3 || parsed.Failed != 2 || parsed.Skipped != 1 {
		t.Fatalf("the JSON report differs:\n%s", raw)
	}
	crash := parsed.Phases[3]
	if crash.Before != `{"a":{"count":0,"value":0},"b":{"count":1,"value":5}}` || crash.After != `{"a":{"count":0,"value":0},"b":{"count":2,"value":10}}` {
		t.Fatalf("before %s, after %s", crash.Before, crash.After)
	}

	raw, err = rep.FormatJUnit()
	if err != nil {
		t.Fatal(err)
	}
	var suites junitTestSuites
	if err := xml.Unmarshal(raw, &suites); err != nil {
		t.Fatal(err)
	}
	suite := suites.Suites[0]
	if suite.Tests != 6 || suite.Failures != 2 || suite.Skipped != 1 || suite.Cases[3].Name != "CHAIN_CRASH_2_3" || suite.Cases[3].Failure == nil {
		t.Fatalf("unexpected JUnit report:\n%s", raw)
	}
	wantText(t, rep.FormatMarkdown(), "| `CHAIN_CRASH_2_3` | **FAIL** |", "| `CHAIN_DRIFT_1_2` | **SKIP** |")
	wantText(t, rep.FormatTable(),
		"Leftovers Report: test-chain (reason=CHAIN_ROLLBACK_LEAK)",
		"- CHAIN_CRASH_2_3 step 1 (a)\n",
		"- Residual CHAIN_CRASH_2_3 b.value: expected 5, still 10\n",
	)
}

func TestChainStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	steps := honestSteps(t)
	steps[1].target.onWrite = func(r *http.Request) {
		cancel()
		<-r.Context().Done()
	}
	start := time.Now()
	rep, err := openChain(t, steps...).run(ctx)
	if rep != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v and %v", rep, err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("it took %s to stop", took)
	}
}

func TestChainRejectsBadFiles(t *testing.T) {
	t.Setenv("CHAIN_KEY", "sk_test_chain")
	target := newChainTarget(t)
	good := testStep{target: target}.write(t, "good")
	change := func(f func(*ChainStep)) ChainStep {
		st := good
		st.Name = "other"
		f(&st)
		return st
	}
	manifest := func(path ...string) string { return absPath(t, append([]string{compensators}, path...)...) }
	for _, tc := range []struct {
		name  string
		steps []ChainStep
		want  string
	}{
		{"one step", []ChainStep{good}, "needs at least two steps, got 1"},
		{"same name", []ChainStep{good, good}, `steps 1 and 2 have the same name "good"`},
		{"no manifest", []ChainStep{good, change(func(s *ChainStep) { s.Manifest = "" })}, "step 2 (other) needs a manifest"},
		{"tool pair", []ChainStep{good, change(func(s *ChainStep) { s.MCPURL = target.URL })}, "step 2 (other) needs a manifest"},
		{"manifest not there", []ChainStep{good, change(func(s *ChainStep) { s.Manifest = "nope.yaml" })}, "step 2 (other): manifest validation failed"},
		{"input not there", []ChainStep{good, change(func(s *ChainStep) { s.InputFile = "nope.json" })}, "nope.json"},
		{"input is no JSON", []ChainStep{good, change(func(s *ChainStep) { s.InputFile = good.Manifest })}, "step 2 (other): parse "},
		{"URL not set", []ChainStep{good, change(func(s *ChainStep) { s.TargetURL, s.TargetURLEnv = "", "CHAIN_NOT_SET" })}, "targetUrlEnv CHAIN_NOT_SET is not set"},
		{"no secret", []ChainStep{good, change(func(s *ChainStep) { s.Manifest = manifest("slack", "message_post.yaml") })}, "SAGAD_SECRET_SLACK_BOT_TOKEN"},
		{"no DSN", []ChainStep{good, change(func(s *ChainStep) { s.Manifest = manifest("postgres", "orders_update_status.yaml") })}, "SAGAD_SECRET_POSTGRES_ORDERS_RW_DSN"},
		{"approval in the middle", []ChainStep{change(func(s *ChainStep) {
			s.Manifest, s.StripeTestKeyEnv = manifest("stripe", "refund_create.yaml"), "CHAIN_KEY"
		}), good}, "step 1 (other) waits for an approval, only the last step may do that"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Run(context.Background(), Options{ChainPath: writeChain(t, tc.steps...)})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want an error with %q, got %v", tc.want, err)
			}
		})
	}

	path := filepath.Join(t.TempDir(), "chain.yaml")
	if err := os.WriteFile(path, []byte("name: x\nsteps:\n  - manifest: a.yaml\n    driftHok: touch x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadChain(path); err == nil || !strings.Contains(err.Error(), "driftHok") {
		t.Fatalf("want an error about the unknown field, got %v", err)
	}
	if target.count != 0 || target.reads != 0 {
		t.Fatalf("a bad file must not reach a target, got %d reads", target.reads)
	}
}

func TestExampleChainLoads(t *testing.T) {
	for _, env := range []string{"SAGAD_ORDERS_DSN", "SAGAD_MOCK_URL", "SAGAD_STRIPE_TEST_KEY"} {
		t.Setenv(env, "http://127.0.0.1:1")
	}
	path := filepath.Join("..", "..", "..", "examples", "verify-chain", "chain.yaml")
	cfg, err := LoadChain(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := newChain(context.Background(), cfg, filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	c.close()
	if len(c.steps) != 3 {
		t.Fatalf("want 3 steps, got %d", len(c.steps))
	}
}

func TestChainWithPostgres(t *testing.T) {
	dsn := os.Getenv("SAGAD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SAGAD_TEST_POSTGRES_DSN not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	exec := func(sql string) {
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Error(err)
		}
	}
	exec(`DROP TABLE IF EXISTS verify_chain_orders; CREATE TABLE verify_chain_orders (id TEXT PRIMARY KEY, status TEXT NOT NULL);
		INSERT INTO verify_chain_orders VALUES ('ord_1', 'delivered')`)
	defer exec(`DROP TABLE verify_chain_orders`)
	raw, err := ocs.LoadFile(filepath.Join(compensators, "postgres", "orders_update_status.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(t.TempDir(), "order.yaml")
	text := strings.NewReplacer("FROM orders", "FROM verify_chain_orders", "UPDATE orders", "UPDATE verify_chain_orders").Replace(string(raw))
	if err := os.WriteFile(manifest, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}

	order := ChainStep{SuiteEntry: SuiteEntry{
		Name:           "order",
		Manifest:       manifest,
		PostgresDSNEnv: "SAGAD_TEST_POSTGRES_DSN",
		Input:          map[string]any{"order_id": "ord_1", "new_status": "disputed"},
	}, DriftHook: fromOutside(t, func() { exec(`UPDATE verify_chain_orders SET status = 'cancelled'`) })}
	steps := honestSteps(t)
	rep, err := Run(ctx, Options{ChainPath: writeChain(t, order, steps[0].write(t, "a"), steps[1].write(t, "b"))})
	if err != nil {
		t.Fatal(err)
	}
	wantRows(t, rep, 6)
}
