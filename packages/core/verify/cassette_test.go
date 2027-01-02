package verify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const cassetteSecret = "sk_test_" + "cassette0001"

// newBalanceMock is a stateful stand-in for the Stripe customer balance API
// that leaks its caller's credentials back in headers and body.
func newBalanceMock() *httptest.Server {
	var mu sync.Mutex
	balance := 0
	byKey := map[string]map[string]any{}
	txns := []map[string]any{}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "session=cookievalue123")
		w.Header().Set("X-Api-Key", "headerkey12345")
		var out map[string]any
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/balance_transactions"):
			out = map[string]any{"data": txns, "has_more": false}
		case r.Method == http.MethodGet:
			out = map[string]any{"balance": balance}
		default:
			key := r.Header.Get("Idempotency-Key")
			if out = byKey[key]; out == nil {
				amount, _ := strconv.Atoi(r.PostFormValue("amount"))
				balance += amount
				meta := map[string]any{"reversed": "false"}
				for _, field := range []string{"sagad_forward_key", "sagad_compensate_key", "original_balance_txn_id"} {
					if v := r.PostFormValue("metadata[" + field + "]"); v != "" {
						meta[field] = v
					}
				}
				for _, txn := range txns {
					if txn["id"] == meta["original_balance_txn_id"] {
						txn["metadata"].(map[string]any)["reversed"] = "true"
					}
				}
				out = map[string]any{"id": "cbtxn_" + strconv.Itoa(len(txns)+1), "amount": amount, "ending_balance": balance, "metadata": meta}
				txns = append(txns, out)
				byKey[key] = out
			}
		}
		out["client_secret"], out["echo"] = "bodysecret12345", r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(out)
	}))
}

func balanceOptions(t *testing.T, amount int) Options {
	t.Helper()
	t.Setenv("CASSETTE_STRIPE_KEY", cassetteSecret)
	return Options{
		Mode:             ModeManifest,
		ManifestPath:     filepath.Join("..", "..", "..", "compensators", "stripe", "customer_balance_credit.yaml"),
		StripeTestKeyEnv: "CASSETTE_STRIPE_KEY",
		Torture:          true,
		Input: map[string]any{
			"customer_id": "cus_Cassette1", "amount_cents": amount, "currency": "usd", "reason": "cassette",
		},
	}
}

func outcomes(r *Report) string {
	var b strings.Builder
	for _, p := range r.Phases {
		b.WriteString(string(p.Phase) + "=" + string(p.Status) + " ")
	}
	return b.String()
}

func record(t *testing.T) (path string, report *Report) {
	t.Helper()
	srv := newBalanceMock()
	defer srv.Close() // closed before any replay
	path = filepath.Join(t.TempDir(), "cassette.json")
	opts := balanceOptions(t, 500)
	opts.TargetURL, opts.RecordCassette = srv.URL, path
	report, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	return path, report
}

func TestCassetteReplaysOfflineAndScrubs(t *testing.T) {
	path, recorded := record(t)
	if !recorded.AllPassed {
		t.Fatalf("not all phases passed while recording:\n%s", recorded.FormatTable())
	}
	raw, err := os.ReadFile(path) //nolint:gosec // temp file inside t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{cassetteSecret, "cookievalue123", "headerkey12345", "bodysecret12345"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("cassette contains %q", secret)
		}
	}

	// The replay needs neither the target nor the real key.
	opts := balanceOptions(t, 500)
	t.Setenv("CASSETTE_STRIPE_KEY", "not-the-real-key")
	opts.ReplayCassette = path
	for range 3 {
		replayed, err := Run(context.Background(), opts)
		if err != nil {
			t.Fatalf("replay: %v", err)
		}
		if got, want := outcomes(replayed), outcomes(recorded); got != want {
			t.Fatalf("replay differs:\n got %s\nwant %s", got, want)
		}
	}
}

func TestCassetteMismatchFails(t *testing.T) {
	path, _ := record(t)
	for name, tc := range map[string]struct {
		amount int
		edit   func(*tape)
		want   string
	}{
		"different request": {amount: 501, want: "replay mismatch at interaction"},
		"recording runs out": {amount: 500, want: "want the end of the cassette", edit: func(tp *tape) {
			tp.Interactions = tp.Interactions[:len(tp.Interactions)-1]
		}},
		"recorded calls not made": {amount: 500, want: "never requested", edit: func(tp *tape) {
			tp.Interactions = append(tp.Interactions, tp.Interactions[0])
		}},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(path) //nolint:gosec // temp file inside t.TempDir()
			if err != nil {
				t.Fatal(err)
			}
			var tp tape
			if err := json.Unmarshal(raw, &tp); err != nil {
				t.Fatal(err)
			}
			if tc.edit != nil {
				tc.edit(&tp)
			}
			edited := filepath.Join(t.TempDir(), "cassette.json")
			raw, _ = json.Marshal(tp)
			if err := os.WriteFile(edited, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			opts := balanceOptions(t, tc.amount)
			opts.ReplayCassette = edited
			if _, err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestCassetteScriptMode(t *testing.T) {
	// Commands run under sh -c, or cmd /C on Windows. Both ship curl.
	url := `"$SAGAD_FAULT_PROXY_URL/count?key=`
	key := `$SAGAD_CALL_KEY"`
	if runtime.GOOS == "windows" {
		url, key = `"%SAGAD_FAULT_PROXY_URL%/count?key=`, `%SAGAD_CALL_KEY%"`
	}
	count := 0
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPost:
			count = 1
		case http.MethodDelete:
			count = 0
		}
		_, _ = io.WriteString(w, strconv.Itoa(count))
	}))
	path := filepath.Join(t.TempDir(), "cassette.json")
	opts := Options{
		Mode:               ModeScript,
		ProbeCmd:           "curl -fsS " + url + key,
		ActCmd:             "curl -fsS -X POST " + url + key,
		UndoCmd:            "curl -fsS -X DELETE " + url + key,
		FaultProxyUpstream: srv.URL,
		Torture:            true,
		RecordCassette:     path,
	}
	recorded, err := Run(context.Background(), opts)
	srv.Close()
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	opts.RecordCassette, opts.ReplayCassette, opts.FaultProxyUpstream = "", path, ""
	replayed, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if got, want := outcomes(replayed), outcomes(recorded); got != want {
		t.Fatalf("replay differs:\n got %s\nwant %s", got, want)
	}

	// An undo that stops calling the target must not pass on recorded state.
	opts.UndoCmd = "exit 0"
	if _, err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "replay mismatch") {
		t.Fatalf("err = %v", err)
	}
}

func TestCassetteRejectsUnsupportedUse(t *testing.T) {
	ctx := context.Background()
	for name, opts := range map[string]Options{
		"both":                {Mode: ModeScript, RecordCassette: "a", ReplayCassette: "b"},
		"mcp mode":            {Mode: ModeMCP, RecordCassette: "a"},
		"record, no upstream": {Mode: ModeScript, RecordCassette: "a"},
		"record, no target":   {Mode: ModeManifest, RecordCassette: "a"},
		"missing cassette":    {Mode: ModeScript, ReplayCassette: filepath.Join(t.TempDir(), "none")},
	} {
		if _, err := Run(ctx, opts); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestCassetteScrubbing(t *testing.T) {
	c := &cassette{}
	for in, want := range map[string]string{ //nolint:gosec // synthetic test data verifying redaction
		`{"b":9007199254740993,"a":1}`:            `{"b":9007199254740993,"a":1}`,
		`{"data":[{"access_token":"abc123xyz"}]}`: `{"data":[{"access_token":"[REDACTED]"}]}`,
		`{"api_key":12345,"n":9007199254740993}`:  `{"api_key":"[REDACTED]","n":9007199254740993}`,
		`token=abc123&x=1`:                        `token=[REDACTED]&x=1`,
	} {
		if got := c.scrubText(in); got != want {
			t.Errorf("scrubText(%s) = %s, want %s", in, got, want)
		}
	}
	if got := c.scrubForm("b=2&client_secret=shh&a=1"); got != "a=1&b=2&client_secret=%5BREDACTED%5D" {
		t.Errorf("scrubForm = %s", got)
	}
}
