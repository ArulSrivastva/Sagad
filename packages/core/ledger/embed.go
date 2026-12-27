package ledger

import "embed"

// migrationsFS embeds all PostgreSQL and SQLite SQL migration files into the binary
// so sagad does not depend on working-directory paths at runtime.
//
//go:embed migrations/postgres/*.sql migrations/sqlite/*.sql
var migrationsFS embed.FS

type migration struct {
	version int
	up      string
	down    string
}

var schemaMigrations = []migration{
	{
		version: 1,
		up:      "0001_initial_schema.up.sql",
		down:    "0001_initial_schema.down.sql",
	},
	{
		version: 2,
		up:      "0002_shadow_mode.up.sql",
		down:    "0002_shadow_mode.down.sql",
	},
	{
		version: 3,
		up:      "0003_correctness_hardening.up.sql",
		down:    "0003_correctness_hardening.down.sql",
	},
	{
		version: 4,
		up:      "0004_pr16_dedup_and_gates.up.sql",
		down:    "0004_pr16_dedup_and_gates.down.sql",
	},
	{
		version: 5,
		up:      "0005_runtime_guards.up.sql",
		down:    "0005_runtime_guards.down.sql",
	},
}
