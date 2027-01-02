package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
)

func writeVerifySARIF(path string, reports []*verify.Report) error {
	if path == "" {
		return nil
	}
	data, err := verify.FormatSARIF(reports)
	if err != nil {
		return fmt.Errorf("format sarif-out: %w", err)
	}
	clean := filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(clean), 0o750); err != nil {
		return fmt.Errorf("prepare sarif-out directory: %w", err)
	}
	if err := os.WriteFile(clean, data, 0o600); err != nil {
		return fmt.Errorf("write sarif-out: %w", err)
	}
	return nil
}

func sarifExecutionError(name, detail string) *verify.Report {
	return &verify.Report{ToolName: name, Phases: []verify.PhaseResult{{Phase: "SAGAD_EXECUTION", Status: verify.StatusFail, Detail: detail}}}
}
