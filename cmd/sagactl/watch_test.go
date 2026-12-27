package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/watch"
)

func TestWatchReportCLIDurationAndFormatting(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "watch.db")
	st, err := watch.OpenStore(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	if err := st.Record(context.Background(), watch.Event{
		ObservedAt:     time.Now().UTC(),
		Method:         "POST",
		ToolName:       "payments.charge",
		TargetPath:     "/v1/charges",
		Classification: watch.ClassWrite,
		UndoCoverage:   watch.CoverageNoUndo,
		StatusCode:     200,
	}); err != nil {
		t.Fatalf("Record: %v", err)
	}
	_ = st.Close()

	var out bytes.Buffer
	if err := runWatchReport(context.Background(), &out, dbPath, "7d", "text"); err != nil {
		t.Fatalf("runWatchReport 7d: %v", err)
	}
	if !strings.Contains(out.String(), "payments.charge") || !strings.Contains(out.String(), "NO_UNDO") {
		t.Fatalf("unexpected watch report output:\n%s", out.String())
	}

	out.Reset()
	if err := runWatchReport(context.Background(), &out, dbPath, "24h", "json"); err != nil {
		t.Fatalf("runWatchReport json: %v", err)
	}
	if !strings.Contains(out.String(), `"no_undo_write_calls": 1`) {
		t.Fatalf("unexpected JSON watch report:\n%s", out.String())
	}
}
