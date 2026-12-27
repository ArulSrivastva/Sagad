package redact

import (
	"strings"
	"testing"
)

func TestScrubSecrets(t *testing.T) {
	customStripe := strings.Join([]string{"sk", "test", "customenvsecret999"}, "_")
	t.Setenv("SAGAD_STRIPE_TEST_KEY", customStripe)
	t.Setenv("SAGAD_SECRET_DEMO", "super_secret_demo_val")

	bearerTok := strings.Join([]string{"my", "secret", "bearer", "token", "123"}, "_")
	stripeTest := "sk" + "_test_" + "51AbCdEfGhIjKlMnOp"
	stripeLive := "sk" + "_live_" + "51AbCdEfGhIjKlMnOp"
	rkTest := "rk" + "_test_" + "51AbCdEfGhIjKlMnOp"
	rkLive := "rk" + "_live_" + "51AbCdEfGhIjKlMnOp"
	ghClassic := "ghp" + "_" + "1234567890abcdef123456"
	ghFine := "github_pat" + "_" + "11ABCDEF0123456789_xyz"
	slackBot := "xoxb" + "-" + "123456789012-123456789012-abcdefgh"

	samples := []string{
		"Bearer " + bearerTok,
		"Basic " + "dXNlcjpwYXNzd29yZA==",
		"Authorization: " + "tok_abc123456",
		stripeTest,
		stripeLive,
		rkTest,
		rkLive,
		ghClassic,
		ghFine,
		slackBot,
		"postgres://user:pass@db.example.com:5432/prod?sslmode=require",
		"super_secret_demo_val",
		customStripe,
	}

	joined := strings.Join(samples, "\n")
	scrubbed := Scrub(joined)
	for _, secret := range []string{
		bearerTok,
		"dXNlcjpwYXNzd29yZA==",
		"tok_abc123456",
		"51AbCdEfGhIjKlMnOp",
		ghClassic,
		ghFine,
		"xoxb" + "-" + "123456789012",
		"user:pass@db.example.com",
		"super_secret_demo_val",
		customStripe,
	} {
		if strings.Contains(scrubbed, secret) {
			t.Fatalf("secret %q leaked after Scrub:\n%s", secret, scrubbed)
		}
	}
}

func FuzzSecretRedactor(f *testing.F) {
	f.Add("Bearer abcdefghijklmnop " + "sk" + "_test_123456789 " + "ghp" + "_abcdefghij1234567890")
	f.Add("postgres://admin:secret@localhost:5432/app")
	f.Add("plain harmless diagnostic message")
	f.Fuzz(func(t *testing.T, input string) {
		out := Scrub(input, "explicit_secret_value_12345")
		if strings.Contains(out, "explicit_secret_value_12345") {
			t.Fatalf("explicit secret leaked in FuzzSecretRedactor: %q", out)
		}
	})
}
