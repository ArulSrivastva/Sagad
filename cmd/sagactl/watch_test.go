package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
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
func TestWatchExportCLIFormats(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "watch.db")

	store, err := watch.OpenStore(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	err = store.Record(context.Background(), watch.Event{
		ObservedAt:     time.Now().UTC(),
		Method:         "POST",
		ToolName:       "payments.charge",
		TargetPath:     "/v1/charges?api_key=secret123",
		Classification: watch.ClassWrite,
		UndoCoverage:   watch.CoverageNoUndo,
		StatusCode:     200,
	})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	_ = store.Close()

	var out bytes.Buffer

	// Verify JSON export.
	if err := runWatchExport(
		context.Background(), &out, dbPath, "7d", "json",
	); err != nil {
		t.Fatalf("runWatchExport JSON: %v", err)
	}

	var jsonEvents []watch.Event
	if err := json.Unmarshal(out.Bytes(), &jsonEvents); err != nil {
		t.Fatalf("invalid JSON export: %v", err)
	}

	if len(jsonEvents) != 1 {
		t.Fatalf("expected 1 JSON event, got %d", len(jsonEvents))
	}

	if strings.Contains(out.String(), "secret123") {
		t.Fatal("JSON export leaked query secret")
	}

	// Verify CSV export.
	out.Reset()

	if err := runWatchExport(
		context.Background(), &out, dbPath, "7d", "csv",
	); err != nil {
		t.Fatalf("runWatchExport CSV: %v", err)
	}

	csvRecords, err := csv.NewReader(&out).ReadAll()
	if err != nil {
		t.Fatalf("invalid CSV export: %v", err)
	}

	if len(csvRecords) != 2 {
		t.Fatalf("expected header and 1 CSV event, got %d rows", len(csvRecords))
	}

	if strings.Contains(out.String(), "secret123") {
		t.Fatal("CSV export leaked query secret")
	}

	// Verify unsupported formats are rejected.
	if err := runWatchExport(
		context.Background(), &out, dbPath, "7d", "xml",
	); err == nil {
		t.Fatal("expected unsupported format error")
	}
}
