package watch

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
)

// WriteEventsJSON writes observed events as JSON.
func WriteEventsJSON(w io.Writer, events []Event) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")

	if err := encoder.Encode(events); err != nil {
		return fmt.Errorf("watch: encode JSON export: %w", err)
	}

	return nil
}

// WriteEventsCSV writes observed events as CSV.
func WriteEventsCSV(w io.Writer, events []Event) error {
	writer := csv.NewWriter(w)

	header := []string{
		"observed_at",
		"method",
		"tool_name",
		"target_path",
		"classification",
		"undo_coverage",
		"status_code",
		"redacted_detail",
	}

	if err := writer.Write(header); err != nil {
		return fmt.Errorf("watch: write CSV header: %w", err)
	}

	for _, event := range events {
		record := []string{
			event.ObservedAt.Format("2006-01-02T15:04:05.999999999Z07:00"),
			event.Method,
			event.ToolName,
			event.TargetPath,
			string(event.Classification),
			string(event.UndoCoverage),
			fmt.Sprintf("%d", event.StatusCode),
			event.RedactedDetail,
		}

		if err := writer.Write(record); err != nil {
			return fmt.Errorf("watch: write CSV record: %w", err)
		}
	}

	writer.Flush()

	if err := writer.Error(); err != nil {
		return fmt.Errorf("watch: flush CSV export: %w", err)
	}

	return nil
}
