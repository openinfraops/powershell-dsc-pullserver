package store

import "embed"

// migrationsFS embeds the numbered migration SQL variants (0001_initial and
// 0002_v2_0_0, each with a sqlite and an mssql file) so the binary no longer
// depends on a db/ directory next to the executable.
//
//go:embed migrations
var migrationsFS embed.FS
