<!-- graft:start -->
## Graft — repo context graph

This repo is indexed in `graft/`: small linked markdown nodes that explain each
system and carry exact file:line spans, kept in sync with the code through git.

For ANY task here — understanding how something works, finding where code lives,
or scoping a change — get context from the graph before grepping or opening
source files. Re-ask freely (it's cheap) and reuse literal identifiers you
already have (symbol, error string, file name) as the query. New to this repo?
Run `graft map` first — a token-budgeted orientation (dir clusters, hubs,
hotspots), no LLM, no key.

- Run `graft ask "<your question>" --source` → ranked nodes with the relevant
  code spans inlined (each hit's ≤8-line crux by default; `--full` for whole
  definitions when the crux isn't enough). Match the tool to the task shape:
  for understanding or editing, the top node IS the answer — cite its
  `covers:` file:line spans and edit straight from `--source`. For
  exhaustive tasks ("every occurrence / every caller of this pattern"), ranked
  results are top-N, not complete — run `graft grep "<literal>"` instead
  (exhaustive over indexed files, grouped by enclosing symbol), falling back
  to raw `grep -rn` only for unindexed files.
- `graft skeleton <file>` → every definition's signature + span, ~10× cheaper
  than reading the file; use it to skim an API surface.
- `graft callers <symbol>` gives precomputed, exact edges — who calls this.
  Add `--direction out` for what it calls, or `--depth N` to walk
  transitively for the full blast radius. For structural questions, skip
  ranking and use this directly.
- Or browse: `graft/INDEX.md` lists every node; follow the links.
- Monorepos and folders of multiple repos rank fairly across sub-projects —
  hits carry `[scope/]` labels naming which one they're from. Narrow with
  `graft ask "<task>" --in <scope>/` once you know where you're working.

If a returned span is truncated ("+N more lines"), open the file at that exact
range before finalizing. Only open source files when a node genuinely lacks a
needed detail, and then at the exact file:line the node points to — never
re-read whole files.

After big code changes, refresh the graph with `graft build` (deterministic,
no API key, $0).

### Go call edges (`--lsp`)

The map for Go is built with `graft build --lsp`, which adds compiler-grade
`lsp_resolved` call edges (method calls on types the static pass can't type) via
`gopls`. gopls only, so `--lsp` is best-effort:

- To reproduce locally after a big change: `graft build --lsp`.
- If `gopls` is not on your `PATH`, the build still succeeds but produces no
  `lsp_resolved` edges — the AST graph remains.
- Install gopls (requires a Go toolchain ≥ 1.27 as of v0.24.0):
  `go install golang.org/x/tools/gopls@latest`.
<!-- graft:end -->

## Mandatory graft usage + token reporting

The maintainer requires the agent to use the graft map for EVERY task in this
repo, and to report the token savings at the end of each reply.

Rules (non-negotiable):

1. **Always use graft first.** Before grepping or opening source files, query
   the map — `graft map` (orientation), `graft ask "<question>" --source`,
   `graft skeleton <file>`, `graft grep "<literal>"`, `graft callers <symbol>`.
   Pick the command that matches the task shape, per the section above.
2. **Capture and report the savings and the consumption.** Each graft command
   prints two figures: `[graft] tokens saved ≈ N (P%)` and
   `this output ≈ X tok` (the actual context tokens the graft output consumed).
   Collect the per-call `N` (saved) and `X` (consumed) across the turn and, at
   the end of your reply, sum each and state both totals, e.g.:
   `🌱 graft saved ~N tokens this turn · consumed ~X tokens`.
   Report consumed alongside saved on every reply, not just the savings.
3. **Do not re-read whole files** the map already covers. Open a source file
   only at the exact `file:line` a node points to, and only when the node lacks
   a needed detail.
4. **Keep the map fresh.** After any code change, run `graft build --lsp` so the
   map (and the drift-check CI) stay accurate.
5. **`graft/` is a local cache — never commit it.** Commit only the wiring
   (`.claude/`, `AGENTS.md`, `opencode.json`, `.mcp.json`, `.github/`, `.ignore`).

