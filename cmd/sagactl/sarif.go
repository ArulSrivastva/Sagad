package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
)

func writeVerifySARIF(path string, reports []*verify.Report, fileEnv ...string) error {
	if path == "" {
		return nil
	}
	secrets := make([]string, 0, len(fileEnv))
	for _, entry := range fileEnv {
		if _, value, ok := strings.Cut(entry, "="); ok && value != "" {
			secrets = append(secrets, value)
		}
	}
	data, err := verify.FormatSARIF(reports, secrets...)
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
