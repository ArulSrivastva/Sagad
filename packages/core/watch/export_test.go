package watch

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestExportEventsFilteringAndRedaction(t *testing.T) {
	ctx := context.Background()
	dbPath := t.TempDir() + "/watch.db"

	store, err := OpenStore(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	now := time.Now().UTC()

	events := []Event{
		{
			ObservedAt:     now,
			Method:         "POST",
			ToolName:       "payments.charge",
			TargetPath:     "/charge?api_key=secret123",
			Classification: ClassWrite,
			UndoCoverage:   CoverageNoUndo,
			StatusCode:     200,
			RedactedDetail: "access_token=tokensecret123",
		},
		{
			ObservedAt:     now,
			Method:         "PUT",
			ToolName:       "payments.refund",
			TargetPath:     "/refund",
			Classification: ClassWrite,
			UndoCoverage:   CoverageUnverifiedUndo,
			StatusCode:     200,
		},
		{
			ObservedAt:     now,
			Method:         "GET",
			ToolName:       "payments.list",
			TargetPath:     "/payments",
			Classification: ClassRead,
			UndoCoverage:   CoverageNoUndo,
			StatusCode:     200,
		},
		{
			ObservedAt:     now,
			Method:         "POST",
			ToolName:       "payments.safe",
			TargetPath:     "/safe",
			Classification: ClassWrite,
			UndoCoverage:   CoverageVerifiedUndo,
			StatusCode:     200,
		},
	}

	for _, event := range events {
		if err := store.Record(ctx, event); err != nil {
			t.Fatalf("Record: %v", err)
		}
	}

	exported, err := store.ExportEvents(ctx, 24*time.Hour)
	if err != nil {
		t.Fatalf("ExportEvents: %v", err)
	}

	if len(exported) != 2 {
		t.Fatalf("expected 2 uncovered write events, got %d", len(exported))
	}

	for _, event := range exported {
		if event.Classification != ClassWrite {
			t.Errorf("unexpected classification: %s", event.Classification)
		}
		if event.UndoCoverage == CoverageVerifiedUndo {
			t.Errorf("verified event should not be exported")
		}
	}

	var combined strings.Builder

	for _, event := range exported {
		combined.WriteString(event.TargetPath)
		combined.WriteString(event.RedactedDetail)
	}

	for _, secret := range []string{"secret123", "tokensecret123"} {
		if strings.Contains(combined.String(), secret) {
			t.Errorf("secret %q leaked in exported fields: %s", secret, combined.String())
		}
	}

	if !strings.Contains(combined.String(), "[REDACTED]") {
		t.Errorf("expected redaction marker in exported fields: %s", combined.String())
	}
}

func TestWriteEventsJSON(t *testing.T) {
	events := []Event{
		{
			ObservedAt:     time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC),
			Method:         "POST",
			ToolName:       "payments.charge",
			TargetPath:     "/charge",
			Classification: ClassWrite,
			UndoCoverage:   CoverageNoUndo,
			StatusCode:     200,
		},
	}

	var out bytes.Buffer

	if err := WriteEventsJSON(&out, events); err != nil {
		t.Fatalf("WriteEventsJSON: %v", err)
	}

	var decoded []Event
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}

	if len(decoded) != 1 || decoded[0].ToolName != "payments.charge" {
		t.Fatalf("unexpected JSON output: %+v", decoded)
	}
}

func TestWriteEventsCSV(t *testing.T) {
	events := []Event{
		{
			ObservedAt:     time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC),
			Method:         "POST",
			ToolName:       "payments.charge",
			TargetPath:     "/charge",
			Classification: ClassWrite,
			UndoCoverage:   CoverageNoUndo,
			StatusCode:     200,
		},
	}

	var out bytes.Buffer

	if err := WriteEventsCSV(&out, events); err != nil {
		t.Fatalf("WriteEventsCSV: %v", err)
	}

	records, err := csv.NewReader(&out).ReadAll()
	if err != nil {
		t.Fatalf("invalid CSV output: %v", err)
	}

	if len(records) != 2 {
		t.Fatalf("expected header and one record, got %d rows", len(records))
	}

	if records[0][0] != "observed_at" || records[0][1] != "method" {
		t.Fatalf("unexpected CSV header: %v", records[0])
	}

	if records[1][2] != "payments.charge" {
		t.Fatalf("unexpected CSV event: %v", records[1])
	}
}
