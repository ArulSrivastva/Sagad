package main

import (
	"encoding/json"
	"fmt"

	"github.com/ArulSrivastva/Sagad/packages/core/draft"
	"github.com/spf13/cobra"
)

func newDraftCmd() *cobra.Command {
	var mcpURL, openAPIPath, outDir string
	var allowPrivate, asJSON bool

	cmd := &cobra.Command{
		Use:   "draft",
		Short: "Draft unverified OCS v0.1 manifests from an upstream MCP server or OpenAPI spec",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var (
				results []draft.DraftResult
				err     error
			)
			switch {
			case mcpURL != "" && openAPIPath != "":
				return fmt.Errorf("specify either --mcp-url or --openapi, not both")
			case mcpURL != "":
				results, err = draft.DraftFromMCP(cmd.Context(), draft.Options{
					MCPURL:       mcpURL,
					OutDir:       outDir,
					AllowPrivate: allowPrivate,
				})
			case openAPIPath != "":
				results, err = draft.DraftFromOpenAPI(openAPIPath, outDir)
			default:
				return fmt.Errorf("specify either --mcp-url <url> or --openapi <path>")
			}
			if err != nil {
				return err
			}
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(results)
			}
			for _, r := range results {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "DRAFTED %-32s rev=%-14s preflight=%-20s undo=%-20s -> %s\n",
					r.ToolName, r.Reversibility, r.PreflightTool, r.UndoTool, r.OutputPath)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Note: drafted manifests are marked verification-status=unverified. Run `sagactl verify --stamp` before enabling --require-verified-manifests.\n")
			return nil
		},
	}

	cmd.Flags().StringVar(&mcpURL, "mcp-url", "", "Upstream MCP HTTP endpoint URL")
	cmd.Flags().StringVar(&openAPIPath, "openapi", "", "Path to OpenAPI 3.0/3.1 YAML or JSON specification")
	cmd.Flags().StringVar(&outDir, "out", "drafted-manifests", "Output directory for generated OCS v0.1 YAML manifests")
	cmd.Flags().BoolVar(&allowPrivate, "allow-private-network", false, "Allow private/loopback upstream MCP URLs (local dev/tests only)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit machine-readable JSON draft summary")
	return cmd
}
