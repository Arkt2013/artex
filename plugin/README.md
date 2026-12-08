# ARTEX MCP plugin

A local, passive-first security research toolkit that any MCP-capable agent
(Claude Code, Cursor, OpenCode, Codex, Gemini/Antigravity, ...) can use.

It is the headless half of ARTEX: no web UI, no PostgreSQL, no autonomous
scanning. It records the browser traffic a researcher generates by hand,
analyses it, enforces the program's scope, keeps an asset/coverage ledger,
and drafts evidence-bound SRC reports for human review.

- **No active testing.** There is no replay, scan, fuzz or brute-force tool.
- **Human in the loop.** A finding is only marked `verified_by_human` after a
  person reproduced it; the plugin never submits anything.
- **Evidence or it didn't happen.** A finding can only be bound to a real
  exchange with a verbatim quote that must exist in the captured traffic.

## Requirements

- Linux/macOS, Go 1.26+ only if you build from source (`install.sh` builds it).
- An MCP-capable agent.
- Nothing else: traffic and state live in SQLite files under `~/.artex`.

## Install

```bash
# from the repository root
plugin/scripts/install.sh --agent opencode     # or cursor, gemini, claude, codex
plugin/scripts/install.sh --all                # every agent config dir found
```

The script builds `plugin/bin/artex-mcp` and merges the server entry into the
agent config (with a timestamped backup). It never sends traffic anywhere.

Manual configuration (`mcp.example.json`):

```json
{
  "mcpServers": {
    "artex": {
      "command": "/absolute/path/to/ARTEX/plugin/bin/artex-mcp",
      "args": ["serve", "--data", "/home/you/.artex", "--proxy", "127.0.0.1:8788"]
    }
  }
}
```

OpenCode uses its own shape:

```json
{
  "mcp": {
    "servers": {
      "artex": {
        "type": "local",
        "command": ["/absolute/path/to/artex-mcp", "serve", "--data", "/home/you/.artex", "--proxy", "127.0.0.1:8788"]
      }
    }
  }
}
```

## Use

1. Start the recording proxy (once; or let an agent session start it):
   `plugin/bin/artex-mcp proxy`
2. Trust the MITM CA in the browser:
   `plugin/bin/artex-mcp ca` prints the PEM path (import it into the browser or
   the system trust store).
3. Point the browser's proxy at `127.0.0.1:8788` (or use an extension such as
   `extension/` for Chrome traffic ingestion).
4. Browse the target as the authorized user would.
5. In the agent: `project_manage` → `scope_manage` → `scope_check` →
   `traffic_search` → `asset_sync_from_traffic` → `finding_manage` →
   `finding_bind_traffic` → `report_export_src`.

Shared mode: run one long-lived server for several agent sessions:

```bash
plugin/bin/artex-mcp serve --http 127.0.0.1:8790 --proxy 127.0.0.1:8788
```

## Tools (16 + 1 opt-in)

| Tool | Read-only | Purpose |
| --- | --- | --- |
| `proxy_status` | yes | proxy address, CA path, counts, active project |
| `traffic_hosts` | yes | hosts with exchange counts |
| `traffic_search` | yes | metadata search: host/method/status/path/full-text |
| `traffic_get` | yes | one exchange: headers + truncated bodies |
| `traffic_blob` | yes | spilled body chunks by hash |
| `traffic_messages` | yes | WebSocket/SSE frames |
| `traffic_import_har` | no | import a browser .har export |
| `traffic_export_har` | yes | export filtered traffic to .har |
| `project_manage` | no | create/list/switch/update SRC projects |
| `scope_manage` | no | allow/deny/ignored-vendor rules |
| `scope_check` | yes | compliance verdict for a URL |
| `asset_sync_from_traffic` | no | extract in-scope domains/endpoints |
| `asset_coverage` | no | list assets / mark testing status |
| `finding_manage` | no | draft, update, read, list findings |
| `finding_bind_traffic` | no | bind verbatim evidence (rejects fakes) |
| `report_export_src` | yes | redacted Markdown SRC draft + checklist |
| `request_send` | no (opt-in) | ONE request behind three gates: hard rules, agent self-check, explicit human approval (`--enable-replay`) |

## Opt-in request sending

`request_send` exists only with `--enable-replay` (or `install.sh --enable-replay`).
Each send passes three gates, in order:

1. **Hard rules** (`internal/plugin/sendguard`): target must be `in_scope`,
   http(s) only, method limited to GET/HEAD/OPTIONS/POST/PUT/PATCH (DELETE and
   friends never), body ≤ 64 KiB, ≤ 50 headers, no embedded URL credentials, no
   header injection, no destructive payloads (DROP TABLE, `rm -rf`, shell exec…).
   A blocker can never be overridden by the later gates.
2. **Agent self-check**: the caller must state `purpose`, `expected_result`,
   `risk_notes` and attest `minimal=true`, otherwise no preview is built.
3. **Human approval**: `action=preview` returns an `approval_id` plus the exact
   request and a risk verdict; `action=send` needs that id and
   `approved_by_user=true` after you explicitly approve. Ids are single-use,
   expire after 10 minutes, with a 3 s interval and 25 sends per run.

Every sent exchange goes through the recording proxy, so it is captured like
normal traffic and can be bound as evidence afterwards.

## Skills

`plugin/skills/` ships cross-agent skills (agentskills.io format): the new
`src-passive-triage` and `src-report-draft`, plus cleaned `finding-evidence`,
`api-recon`, `api-security`, `codeaudit`, `patch-diff`,
`third-party-code-review`. `plugin/skills-optional/` has `ghidra`, `rea`,
`gsc-sast` for setups that provide the matching external MCP sidecars.

## Data and privacy

- `~/.artex/traffic/` - recorded exchanges + FTS index (SQLite, blobs on disk).
- `~/.artex/plugin.sqlite` - projects, scope rules, assets, findings, evidence bindings.
- Reports are redacted (cookies, auth headers, JWTs, API keys, phone/ID numbers)
  before export, but review them yourself: redaction is best-effort.

## Compliance

This plugin targets authorized SRC / pentest work. It deliberately cannot
scan, brute force or replay requests, and it does not submit reports.
Follow each program's rules: scope, rate limits, forbidden tests, and data
handling. You are responsible for what you do with the traffic you record.

## Development

```bash
go build ./cmd/artex-mcp
go test ./internal/plugin/...
```

See `docs/PLUGIN-ARCHITECTURE.md`.
