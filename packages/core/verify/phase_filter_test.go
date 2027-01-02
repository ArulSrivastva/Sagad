package verify

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParsePhaseFlags(t *testing.T) {
	tests := []struct {
		name        string
		raw         []string
		want        []PhaseName
		wantErrSubs []string
	}{
		{
			name: "nil input",
			raw:  nil,
			want: nil,
		},
		{
			name: "single valid canonical phase",
			raw:  []string{"HAPPY_PATH_ROUNDTRIP"},
			want: []PhaseName{PhaseHappyPathRoundtrip},
		},
		{
			name: "multiple comma-separated phases",
			raw:  []string{"HAPPY_PATH_ROUNDTRIP,CLIENT_RETRY_DEDUP,CONCURRENT_DRIFT_CAS"},
			want: []PhaseName{PhaseHappyPathRoundtrip, PhaseClientRetryDedup, PhaseConcurrentDriftCAS},
		},
		{
			name: "multiple repeated flags",
			raw:  []string{"HAPPY_PATH_ROUNDTRIP", "MID_FORWARD_TIMEOUT_UNKNOWN"},
			want: []PhaseName{PhaseHappyPathRoundtrip, PhaseMidForwardTimeout},
		},
		{
			name: "mixed repeated and comma-separated with duplicates",
			raw:  []string{"HAPPY_PATH_ROUNDTRIP,CLIENT_RETRY_DEDUP", "CLIENT_RETRY_DEDUP,GUARD_OR_GATE_BOUNDARY"},
			want: []PhaseName{PhaseHappyPathRoundtrip, PhaseClientRetryDedup, PhaseGuardOrGateBoundary},
		},
		{
			name: "case insensitive and whitespace padded",
			raw:  []string{"  happy_path_roundtrip , Client_Retry_Dedup  ", "  late_undo_replay"},
			want: []PhaseName{PhaseHappyPathRoundtrip, PhaseClientRetryDedup, PhaseLateUndoReplay},
		},
		{
			name: "trailing and repeated commas around valid names",
			raw:  []string{"HAPPY_PATH_ROUNDTRIP,,CLIENT_RETRY_DEDUP,"},
			want: []PhaseName{PhaseHappyPathRoundtrip, PhaseClientRetryDedup},
		},
		{
			name:        "empty string flag value",
			raw:         []string{""},
			wantErrSubs: []string{"empty phase name", "valid phases:", string(PhaseHappyPathRoundtrip)},
		},
		{
			name:        "whitespace only flag value",
			raw:         []string{"   "},
			wantErrSubs: []string{"empty phase name", "valid phases:"},
		},
		{
			name:        "commas only flag value",
			raw:         []string{" , , "},
			wantErrSubs: []string{"empty phase name", "valid phases:"},
		},
		{
			name:        "second repeated flag empty",
			raw:         []string{"HAPPY_PATH_ROUNDTRIP", "   "},
			wantErrSubs: []string{"empty phase name"},
		},
		{
			name:        "single unknown phase name",
			raw:         []string{"BOGUS_PHASE"},
			wantErrSubs: []string{`unknown phase "BOGUS_PHASE"`, "valid phases:", string(PhaseHappyPathRoundtrip), string(PhaseMidflightPermissionRevoke)},
		},
		{
			name:        "multiple unknown phase names",
			raw:         []string{"HAPPY_PATH_ROUNDTRIP,NO_SUCH_1", "NO_SUCH_2"},
			wantErrSubs: []string{"unknown phases", `"NO_SUCH_1"`, `"NO_SUCH_2"`, "valid phases:"},
		},
		{
			name:        "hyphenated typo rejected",
			raw:         []string{"happy-path-roundtrip"},
			wantErrSubs: []string{`unknown phase "happy-path-roundtrip"`, "valid phases:"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePhaseFlags(tc.raw)
			if len(tc.wantErrSubs) > 0 {
				if err == nil {
					t.Fatalf("expected error containing %v, got nil (parsed=%v)", tc.wantErrSubs, got)
				}
				for _, sub := range tc.wantErrSubs {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q missing substring %q", err.Error(), sub)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNewPhaseFilter(t *testing.T) {
	allValid := ValidPhases()

	tests := []struct {
		name        string
		filter      []PhaseName
		skip        []PhaseName
		wantActive  bool
		wantRun     []PhaseName
		wantSkip    []PhaseName
		wantErrSubs []string
	}{
		{
			name:       "unfiltered default runs all",
			wantActive: false,
			wantRun:    allValid,
		},
		{
			name:       "single filter phase",
			filter:     []PhaseName{PhaseHappyPathRoundtrip},
			wantActive: true,
			wantRun:    []PhaseName{PhaseHappyPathRoundtrip},
			wantSkip:   []PhaseName{PhaseClientRetryDedup, PhaseMidForwardTimeout, PhaseIdempotentUndoRepeat},
		},
		{
			name:       "multiple filter phases",
			filter:     []PhaseName{PhaseHappyPathRoundtrip, PhaseMidCompensateRecovery},
			wantActive: true,
			wantRun:    []PhaseName{PhaseHappyPathRoundtrip, PhaseMidCompensateRecovery},
			wantSkip:   []PhaseName{PhaseClientRetryDedup, PhaseGuardOrGateBoundary},
		},
		{
			name:       "single skip phase",
			skip:       []PhaseName{PhaseConcurrentDriftCAS},
			wantActive: true,
			wantRun:    []PhaseName{PhaseHappyPathRoundtrip, PhaseClientRetryDedup, PhaseGuardOrGateBoundary},
			wantSkip:   []PhaseName{PhaseConcurrentDriftCAS},
		},
		{
			name:       "multiple skip phases",
			skip:       []PhaseName{PhaseConcurrentDriftCAS, PhaseGuardOrGateBoundary, PhaseLateUndoReplay},
			wantActive: true,
			wantRun:    []PhaseName{PhaseHappyPathRoundtrip, PhaseClientRetryDedup},
			wantSkip:   []PhaseName{PhaseConcurrentDriftCAS, PhaseGuardOrGateBoundary, PhaseLateUndoReplay},
		},
		{
			name:       "combine filter and skip subtracts skipped from filtered",
			filter:     []PhaseName{PhaseHappyPathRoundtrip, PhaseClientRetryDedup, PhaseMidForwardTimeout},
			skip:       []PhaseName{PhaseClientRetryDedup},
			wantActive: true,
			wantRun:    []PhaseName{PhaseHappyPathRoundtrip, PhaseMidForwardTimeout},
			wantSkip:   []PhaseName{PhaseClientRetryDedup, PhaseConcurrentDriftCAS},
		},
		{
			name:       "direct raw lowercase and padded PhaseName normalized",
			filter:     []PhaseName{"  happy_path_roundtrip  ", "client_retry_dedup"},
			skip:       []PhaseName{" client_retry_dedup "},
			wantActive: true,
			wantRun:    []PhaseName{PhaseHappyPathRoundtrip},
			wantSkip:   []PhaseName{PhaseClientRetryDedup},
		},
		{
			name:        "conflicting filter and skip leaves zero phases",
			filter:      []PhaseName{PhaseHappyPathRoundtrip},
			skip:        []PhaseName{PhaseHappyPathRoundtrip},
			wantErrSubs: []string{"excludes all phases"},
		},
		{
			name:        "skipping all canonical phases fails",
			skip:        allValid,
			wantErrSubs: []string{"excludes all phases"},
		},
		{
			name:        "unknown filter phase rejected",
			filter:      []PhaseName{"UNKNOWN_X"},
			wantErrSubs: []string{`unknown phase "UNKNOWN_X"`, "valid phases:"},
		},
		{
			name:        "unknown skip phase rejected",
			skip:        []PhaseName{"UNKNOWN_Y"},
			wantErrSubs: []string{`unknown phase "UNKNOWN_Y"`, "valid phases:"},
		},
		{
			name:        "empty filter entry rejected",
			filter:      []PhaseName{"   "},
			wantErrSubs: []string{"empty phase name", "valid phases:"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pf, err := NewPhaseFilter(tc.filter, tc.skip)
			if len(tc.wantErrSubs) > 0 {
				if err == nil {
					t.Fatalf("expected error containing %v, got nil", tc.wantErrSubs)
				}
				for _, sub := range tc.wantErrSubs {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q missing substring %q", err.Error(), sub)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if pf.Active() != tc.wantActive {
				t.Fatalf("Active()=%v, want %v", pf.Active(), tc.wantActive)
			}
			for _, p := range tc.wantRun {
				if !pf.ShouldRun(p) {
					t.Errorf("ShouldRun(%s)=false, want true", p)
				}
			}
			for _, p := range tc.wantSkip {
				if pf.ShouldRun(p) {
					t.Errorf("ShouldRun(%s)=true, want false", p)
				}
			}
		})
	}
}

func newTestBalanceServer(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var mu sync.Mutex
	balance := 0
	byKey := make(map[string]map[string]any)
	var postCount atomic.Int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			mu.Lock()
			bal := balance
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"balance": bal})
			return
		}
		postCount.Add(1)
		_ = r.ParseForm()
		amt, _ := strconv.Atoi(r.FormValue("amount"))
		key := r.Header.Get("Idempotency-Key")
		mu.Lock()
		defer mu.Unlock()
		if key != "" {
			if prev, ok := byKey[key]; ok {
				_ = json.NewEncoder(w).Encode(prev)
				return
			}
		}
		balance += amt
		txn := map[string]any{
			"id":             fmt.Sprintf("txn_%d", postCount.Load()),
			"amount":         amt,
			"ending_balance": balance,
		}
		if key != "" {
			byKey[key] = txn
		}
		_ = json.NewEncoder(w).Encode(txn)
	}))
	t.Cleanup(srv.Close)
	return srv, &postCount
}

func writeTestBalanceManifest(t *testing.T, baseURL string) string {
	t.Helper()
	manifestYAML := `apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: test.balance.credit
  version: 0.1.0
spec:
  reversibility: reversible
  driver: http
  inputSchema:
    type: object
    required: ["customer_id", "amount_cents"]
  preflight:
    timeoutMs: 3000
    method: GET
    url: "` + baseURL + `/v1/customers/{{ .input.customer_id }}"
    extract:
      prior_balance: "$.balance"
  forward:
    timeoutMs: 3000
    method: POST
    url: "` + baseURL + `/v1/customers/{{ .input.customer_id }}/balance_transactions"
    headers:
      Idempotency-Key: "{{ .tx.forward_idempotency_key }}"
      Content-Type: "application/x-www-form-urlencoded"
    bodyTemplate: "amount=-{{ .input.amount_cents }}"
    extract:
      balance_txn_id: "$.id"
      ending_balance: "$.ending_balance"
  compensate:
    timeoutMs: 3000
    method: POST
    url: "` + baseURL + `/v1/customers/{{ .input.customer_id }}/balance_transactions"
    headers:
      Idempotency-Key: "{{ .tx.compensate_idempotency_key }}"
      Content-Type: "application/x-www-form-urlencoded"
    bodyTemplate: "amount={{ .input.amount_cents }}"
    extract:
      reversal_txn_id: "$.id"
  driftCheck:
    mode: strict_cas
    expression: "current.prior_balance == forward.ending_balance"
`
	mPath := filepath.Join(t.TempDir(), "balance.yaml")
	if err := os.WriteFile(mPath, []byte(manifestYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return mPath
}

func phaseNamesOf(r *Report) []PhaseName {
	out := make([]PhaseName, len(r.Phases))
	for i, p := range r.Phases {
		out[i] = p.Phase
	}
	return out
}

func TestVerifyManifestModePhaseFilters(t *testing.T) {
	srv, postCount := newTestBalanceServer(t)
	mPath := writeTestBalanceManifest(t, srv.URL)
	input := map[string]any{"customer_id": "cus_filter", "amount_cents": 1000}

	tests := []struct {
		name        string
		filter      []PhaseName
		skip        []PhaseName
		wantPhases  []PhaseName
		wantPassed  int
		wantSkipped int
		wantMaxPost int64
		wantErrSub  string
	}{
		{
			name:        "single filter HAPPY_PATH_ROUNDTRIP executes only 1 phase",
			filter:      []PhaseName{PhaseHappyPathRoundtrip},
			wantPhases:  []PhaseName{PhaseHappyPathRoundtrip},
			wantPassed:  1,
			wantSkipped: 0,
			wantMaxPost: 2, // 1 forward + 1 compensate
		},
		{
			name:        "multiple filters HAPPY_PATH_ROUNDTRIP and CLIENT_RETRY_DEDUP",
			filter:      []PhaseName{PhaseHappyPathRoundtrip, PhaseClientRetryDedup},
			wantPhases:  []PhaseName{PhaseHappyPathRoundtrip, PhaseClientRetryDedup},
			wantPassed:  2,
			wantSkipped: 0,
		},
		{
			name:       "skip CONCURRENT_DRIFT_CAS and GUARD_OR_GATE_BOUNDARY",
			skip:       []PhaseName{PhaseConcurrentDriftCAS, PhaseGuardOrGateBoundary},
			wantPhases: []PhaseName{PhaseHappyPathRoundtrip, PhaseClientRetryDedup, PhaseMidForwardTimeout, PhaseMidCompensateRecovery},
			wantPassed: 4,
		},
		{
			name:        "combine filter and skip",
			filter:      []PhaseName{PhaseHappyPathRoundtrip, PhaseClientRetryDedup, PhaseMidForwardTimeout},
			skip:        []PhaseName{PhaseClientRetryDedup, PhaseMidForwardTimeout},
			wantPhases:  []PhaseName{PhaseHappyPathRoundtrip},
			wantPassed:  1,
			wantMaxPost: 2,
		},
		{
			name:       "filter selecting script-only phase fails in manifest mode",
			filter:     []PhaseName{PhaseIdempotentUndoRepeat},
			wantErrSub: "no runnable phases for manifest mode",
		},
		{
			name: "skipping all manifest phases fails closed",
			skip: []PhaseName{
				PhaseHappyPathRoundtrip,
				PhaseClientRetryDedup,
				PhaseMidForwardTimeout,
				PhaseConcurrentDriftCAS,
				PhaseMidCompensateRecovery,
				PhaseGuardOrGateBoundary,
			},
			wantErrSub: "no runnable phases for manifest mode",
		},
		{
			name:       "unknown phase fails before running",
			filter:     []PhaseName{"NOT_A_REAL_PHASE"},
			wantErrSub: "unknown phase",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			postCount.Store(0)
			rep, err := Run(context.Background(), Options{
				Mode:         ModeManifest,
				ManifestPath: mPath,
				TargetURL:    srv.URL,
				Input:        input,
				FilterPhases: tc.filter,
				SkipPhases:   tc.skip,
			})
			if tc.wantErrSub != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.wantErrSub)
				}
				if !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("error %q missing %q", err.Error(), tc.wantErrSub)
				}
				if postCount.Load() != 0 {
					t.Fatalf("expected zero HTTP POST calls on validation error, got %d", postCount.Load())
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected Run error: %v", err)
			}
			if !rep.AllPassed {
				t.Fatalf("expected AllPassed=true:\n%s", rep.FormatTable())
			}
			if got := phaseNamesOf(rep); !reflect.DeepEqual(got, tc.wantPhases) {
				t.Fatalf("phases = %v, want %v", got, tc.wantPhases)
			}
			if rep.Passed != tc.wantPassed || rep.Skipped != tc.wantSkipped || rep.Failed != 0 {
				t.Fatalf("counts passed=%d skipped=%d failed=%d, want passed=%d skipped=%d failed=0",
					rep.Passed, rep.Skipped, rep.Failed, tc.wantPassed, tc.wantSkipped)
			}
			if tc.wantMaxPost > 0 && postCount.Load() > tc.wantMaxPost {
				t.Fatalf("observed %d POST calls, want <= %d (other phases should not execute)", postCount.Load(), tc.wantMaxPost)
			}
			// Verify JSON and JUnit reflect only the subset of phases.
			rawJSON, err := rep.FormatJSON()
			if err != nil {
				t.Fatalf("FormatJSON: %v", err)
			}
			var decoded Report
			if err := json.Unmarshal(rawJSON, &decoded); err != nil {
				t.Fatalf("unmarshal JSON: %v", err)
			}
			if len(decoded.Phases) != len(tc.wantPhases) {
				t.Fatalf("JSON phases=%d, want %d", len(decoded.Phases), len(tc.wantPhases))
			}
			rawJUnit, err := rep.FormatJUnit()
			if err != nil {
				t.Fatalf("FormatJUnit: %v", err)
			}
			var suites junitTestSuites
			if err := xml.Unmarshal(rawJUnit, &suites); err != nil {
				t.Fatalf("unmarshal JUnit: %v", err)
			}
			if len(suites.Suites) != 1 || suites.Suites[0].Tests != len(tc.wantPhases) || suites.Suites[0].Failures != 0 {
				t.Fatalf("unexpected JUnit suite counts: %+v", suites.Suites)
			}
		})
	}
}

func TestVerifyScriptModePhaseFiltersAndStandaloneIdempotentUndo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture test uses POSIX sh")
	}
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")
	logFile := filepath.Join(dir, "phases.log")

	resetFiles := func(t *testing.T) {
		t.Helper()
		if err := os.WriteFile(stateFile, []byte(`{"balance":100}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(logFile, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	probeCmd := fmt.Sprintf(`cat %s`, stateFile)
	actCmd := fmt.Sprintf(`echo "$SAGAD_PHASE" >> %s && printf '{"balance":50}' > %s`, logFile, stateFile)
	undoCmd := fmt.Sprintf(`echo "$SAGAD_PHASE" >> %s && printf '{"balance":100}' > %s`, logFile, stateFile)

	// 1. Filtering to HAPPY_PATH_ROUNDTRIP alone should not run dedup or undo_repeat.
	resetFiles(t)
	rep, err := Run(context.Background(), Options{
		Mode:         ModeScript,
		ProbeCmd:     probeCmd,
		ActCmd:       actCmd,
		UndoCmd:      undoCmd,
		Timeout:      10 * time.Second,
		FilterPhases: []PhaseName{PhaseHappyPathRoundtrip},
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if !rep.AllPassed || !reflect.DeepEqual(phaseNamesOf(rep), []PhaseName{PhaseHappyPathRoundtrip}) {
		t.Fatalf("unexpected report:\n%s", rep.FormatTable())
	}
	logged, err := os.ReadFile(filepath.Clean(logFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(logged), "dedup_") || strings.Contains(string(logged), "undo_repeat") {
		t.Fatalf("excluded script phases executed: %s", string(logged))
	}

	// 2. Filtering directly to IDEMPOTENT_UNDO_REPEAT bootstraps its own baseline and PASSES.
	resetFiles(t)
	repIdem, err := Run(context.Background(), Options{
		Mode:         ModeScript,
		ProbeCmd:     probeCmd,
		ActCmd:       actCmd,
		UndoCmd:      undoCmd,
		Timeout:      10 * time.Second,
		FilterPhases: []PhaseName{PhaseIdempotentUndoRepeat},
	})
	if err != nil {
		t.Fatalf("Run IDEMPOTENT_UNDO_REPEAT error: %v", err)
	}
	if !repIdem.AllPassed || repIdem.Passed != 1 || !reflect.DeepEqual(phaseNamesOf(repIdem), []PhaseName{PhaseIdempotentUndoRepeat}) {
		t.Fatalf("expected standalone IDEMPOTENT_UNDO_REPEAT PASS, got:\n%s", repIdem.FormatTable())
	}

	// 3. Filtering to IDEMPOTENT_UNDO_REPEAT on a target with broken non-idempotent undo still catches failure.
	resetFiles(t)
	brokenUndo := fmt.Sprintf(`if [ -f %s.flag ]; then printf '{"balance":150}' > %s; else touch %s.flag && printf '{"balance":100}' > %s; fi`,
		stateFile, stateFile, stateFile, stateFile)
	repBroken, err := Run(context.Background(), Options{
		Mode:         ModeScript,
		ProbeCmd:     probeCmd,
		ActCmd:       actCmd,
		UndoCmd:      brokenUndo,
		Timeout:      10 * time.Second,
		FilterPhases: []PhaseName{PhaseIdempotentUndoRepeat},
	})
	if err != nil {
		t.Fatalf("Run broken IDEMPOTENT_UNDO_REPEAT error: %v", err)
	}
	if repBroken.AllPassed || repBroken.Failed != 1 || repBroken.Phases[0].Phase != PhaseIdempotentUndoRepeat {
		t.Fatalf("expected standalone IDEMPOTENT_UNDO_REPEAT FAIL, got:\n%s", repBroken.FormatTable())
	}
}

func TestVerifyMCPModePhaseFilters(t *testing.T) {
	var mu sync.Mutex
	counter := 0
	var calls atomic.Int64

	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req struct {
			ID     any            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		name, _ := req.Params["name"].(string)
		mu.Lock()
		switch name {
		case "inc":
			counter++
		case "dec":
			counter--
		}
		val := counter
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result":  map[string]any{"value": val},
		})
	}))
	defer mcpSrv.Close()

	// Filter to HAPPY_PATH_ROUNDTRIP -> 1 phase, 0 skipped.
	rep, err := Run(context.Background(), Options{
		Mode:         ModeMCP,
		MCPURL:       mcpSrv.URL,
		ActionTool:   "inc",
		UndoTool:     "dec",
		ProbeTool:    "get",
		FilterPhases: []PhaseName{PhaseHappyPathRoundtrip},
	})
	if err != nil {
		t.Fatalf("MCP filter run failed: %v", err)
	}
	if !rep.AllPassed || rep.Passed != 1 || rep.Skipped != 0 || len(rep.Phases) != 1 {
		t.Fatalf("unexpected MCP filtered report:\n%s", rep.FormatTable())
	}

	// Filter to a script-only phase -> fails before hitting MCP server.
	calls.Store(0)
	_, err = Run(context.Background(), Options{
		Mode:         ModeMCP,
		MCPURL:       mcpSrv.URL,
		ActionTool:   "inc",
		UndoTool:     "dec",
		ProbeTool:    "get",
		FilterPhases: []PhaseName{PhaseLateUndoReplay},
	})
	if err == nil || !strings.Contains(err.Error(), "no runnable phases for mcp mode") {
		t.Fatalf("expected mcp no-runnable-phases error, got %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("expected 0 HTTP calls to MCP server on empty phase selection, got %d", calls.Load())
	}
}

func TestVerifyChainModeRejectsPhaseFilters(t *testing.T) {
	_, err := Run(context.Background(), Options{
		Mode:         ModeChain,
		ChainPath:    "unused.yaml",
		FilterPhases: []PhaseName{PhaseHappyPathRoundtrip},
	})
	if err == nil || !strings.Contains(err.Error(), "not supported in chain mode") {
		t.Fatalf("expected chain mode rejection error, got %v", err)
	}
}
