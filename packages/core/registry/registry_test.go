package registry_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/registry"
)

func TestInstallPackFromLocalDirectory(t *testing.T) {
	src := filepath.Join("testdata", "registry")
	dest := t.TempDir()

	client := registry.NewClient(nil)
	installed, err := client.InstallPack(context.Background(), src, "postgres", dest)
	if err != nil {
		t.Fatalf("InstallPack local postgres: %v", err)
	}
	if len(installed) != 1 || installed[0].Name != "postgres.orders.update_status.yaml" {
		t.Fatalf("unexpected installed list: %+v", installed)
	}
	if _, err := os.Stat(installed[0].Path); err != nil {
		t.Fatalf("installed manifest missing on disk: %v", err)
	}
}

func TestInstallPackFromHTTPS(t *testing.T) {
	src := filepath.Join("testdata", "registry")
	fs := http.FileServer(http.Dir(src))
	srv := httptest.NewTLSServer(fs)
	defer srv.Close()

	dest := t.TempDir()
	client := registry.NewClient(srv.Client())
	installed, err := client.InstallPack(context.Background(), srv.URL, "stripe", dest)
	if err != nil {
		t.Fatalf("InstallPack HTTPS stripe: %v", err)
	}
	if len(installed) != 1 || installed[0].Name != "stripe.customer_balance.credit.yaml" {
		t.Fatalf("unexpected installed list: %+v", installed)
	}
}

func TestInstallPackSecurityRejections(t *testing.T) {
	ctx := context.Background()
	client := registry.NewClient(nil)

	t.Run("reject insecure http:// registry", func(t *testing.T) {
		_, err := client.InstallPack(ctx, "http://example.com/registry", "stripe", t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "http://") {
			t.Fatalf("expected http:// rejection, got %v", err)
		}
	})

	t.Run("reject path traversal in packName", func(t *testing.T) {
		_, err := client.InstallPack(ctx, filepath.Join("testdata", "registry"), "../../etc/passwd", t.TempDir())
		if err == nil {
			t.Fatal("expected packName traversal rejection")
		}
	})

	t.Run("reject path traversal in manifest entry path", func(t *testing.T) {
		regDir := t.TempDir()
		idx := registry.Index{
			Version: "0.1.0",
			Packs: map[string][]registry.ManifestEntry{
				"evil": {{Name: "evil.yaml", Path: "../../etc/passwd", SHA256: strings.Repeat("0", 64)}},
			},
		}
		b, _ := json.Marshal(idx)
		if err := os.WriteFile(filepath.Join(regDir, "registry.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := client.InstallPack(ctx, regDir, "evil", t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "invalid local manifest path") {
			t.Fatalf("expected path traversal rejection, got %v", err)
		}
	})

	t.Run("reject sha256 mismatch before writing", func(t *testing.T) {
		regDir := t.TempDir()
		dest := t.TempDir()
		srcYAML, err := os.ReadFile(filepath.Join("testdata", "registry", "postgres.orders.update_status.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(regDir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = root.Close() }()
		if err := root.WriteFile("pg.yaml", srcYAML, 0o600); err != nil {
			t.Fatal(err)
		}
		idx := registry.Index{
			Version: "0.1.0",
			Packs: map[string][]registry.ManifestEntry{
				"pg": {{Name: "pg.yaml", Path: "pg.yaml", SHA256: strings.Repeat("a", 64)}},
			},
		}
		b, _ := json.Marshal(idx)
		if err := os.WriteFile(filepath.Join(regDir, "registry.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := client.InstallPack(ctx, regDir, "pg", dest); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
			t.Fatalf("expected sha256 mismatch, got %v", err)
		}
		entries, _ := os.ReadDir(dest)
		if len(entries) != 0 {
			t.Fatalf("dest dir must remain empty after checksum mismatch, found %v", entries)
		}
	})

	t.Run("reject invalid OCS manifest even with valid sha256", func(t *testing.T) {
		regDir := t.TempDir()
		dest := t.TempDir()
		bad := []byte(`
apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: pg.bad
  version: 0.1.0
spec:
  reversibility: read_only
  driver: postgres
  inputSchema: { type: object }
  forward:
    timeoutMs: 1000
    sql: "UPDATE orders SET status = '{{ .input.status }}' WHERE id = $1"
`)
		sum := sha256.Sum256(bad)
		if err := os.WriteFile(filepath.Join(regDir, "bad.yaml"), bad, 0o600); err != nil {
			t.Fatal(err)
		}
		idx := registry.Index{
			Version: "0.1.0",
			Packs: map[string][]registry.ManifestEntry{
				"bad": {{Name: "bad.yaml", Path: "bad.yaml", SHA256: hex.EncodeToString(sum[:])}},
			},
		}
		b, _ := json.Marshal(idx)
		if err := os.WriteFile(filepath.Join(regDir, "registry.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := client.InstallPack(ctx, regDir, "bad", dest); err == nil || !strings.Contains(err.Error(), "OCS validation") {
			t.Fatalf("expected OCS validation rejection, got %v", err)
		}
		entries, _ := os.ReadDir(dest)
		if len(entries) != 0 {
			t.Fatalf("dest dir must remain empty after validation failure, found %v", entries)
		}
	})
}
