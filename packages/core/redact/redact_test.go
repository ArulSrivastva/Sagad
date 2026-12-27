package redact

import (
	"strings"
	"testing"
)

func TestScrubSecrets(t *testing.T) {
	t.Setenv("SAGAD_STRIPE_TEST_KEY", "sk_test_customenvsecret999")
	t.Setenv("SAGAD_SECRET_DEMO", "super_secret_demo_val")

	samples := []string{
		"Bearer my_secret_bearer_token_123",
		"Basic dXNlcjpwYXNzd29yZA==",
		"Authorization: tok_abc123456",
		"sk_test_51AbCdEfGhIjKlMnOp",
		"sk_live_51AbCdEfGhIjKlMnOp",
		"rk_test_51AbCdEfGhIjKlMnOp",
		"rk_live_51AbCdEfGhIjKlMnOp",
		"ghp_1234567890abcdef123456",
		"github_pat_11ABCDEF0123456789_xyz",
		"xoxb-123456789012-123456789012-abcdefgh",
		"postgres://user:pass@db.example.com:5432/prod?sslmode=require",
		"super_secret_demo_val",
		"sk_test_customenvsecret999",
	}

	joined := strings.Join(samples, "\n")
	scrubbed := Scrub(joined)
	for _, secret := range []string{
		"my_secret_bearer_token_123",
		"dXNlcjpwYXNzd29yZA==",
		"tok_abc123456",
		"51AbCdEfGhIjKlMnOp",
		"ghp_1234567890abcdef123456",
		"github_pat_11ABCDEF0123456789_xyz",
		"xoxb-123456789012",
		"user:pass@db.example.com",
		"super_secret_demo_val",
		"sk_test_customenvsecret999",
	} {
		if strings.Contains(scrubbed, secret) {
			t.Fatalf("secret %q leaked after Scrub:\n%s", secret, scrubbed)
		}
	}
}

func FuzzSecretRedactor(f *testing.F) {
	f.Add("Bearer abcdefghijklmnop sk_test_123456789 ghp_abcdefghij1234567890")
	f.Add("postgres://admin:secret@localhost:5432/app")
	f.Add("plain harmless diagnostic message")
	f.Fuzz(func(t *testing.T, input string) {
		out := Scrub(input, "explicit_secret_value_12345")
		if strings.Contains(out, "explicit_secret_value_12345") {
			t.Fatalf("explicit secret leaked in FuzzSecretRedactor: %q", out)
		}
	})
}
