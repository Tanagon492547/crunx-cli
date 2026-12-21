# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.1.x` | Yes |

## Security Architecture

CRUX is engineered around **zero-leak reporting**, **secret shielding**, and **multi-project isolation** by default.

### 1. Zero-Leak Reporting & Multi-Project Isolation (`UE-06`, `UE-02`)
- **Outside the Git repository:** Vulnerability reports (`.md`, `.json`) are written to `~/.crux/reports/<project-slug>-<hash8>/<actor>/` by default. CRUX refuses to write into an unignored directory inside any Git working tree (`UE-06`).
- **Collision-free isolation:** `project_id` hashes the normalized canonical path (stripping Windows `\\?\` / `\\?\UNC\` verbatim prefixes and normalizing `/` separators).
- **Owner-only permissions:** Unix enforces `0700` on directories and `0600` on report and SQLite files; Windows applies OS ACL fallback. `latest.*` files are written directly (never symlinks) so Windows does not require elevated privileges.
- **TTL & stray detection:** Expired reports are pruned automatically according to `retention_days`. `crux doctor` flags stray `*.crux-report.{md,json}` and `reports/latest.*` files found inside a repository.

### 2. Redactor & Secret Shield
- **No raw secrets in config:** `MachineConfig::validate()` rejects raw `api_key` and `auth_token` fields in TOML configs and requires `UPPER_SNAKE_CASE` environment variable names (`api_key_env`, `auth_token_env`).
- **Safe API auth headers:** Anthropic keys use `x-api-key`. Google Gemini keys are sent strictly via the `x-goog-api-key` HTTP header — never appended to URL query parameters (`?key=`).
- **Pre-LLM redaction:** The State Distiller redacts IP addresses, filesystem paths, file IDs, tokens/secrets, and user-defined regexes before sending context to any LLM.
- **Masked static findings:** Gitleaks findings mask raw secret values as `***` in intermediate JSON and rendered reports.

### 3. Zero-Retention Team Daemon (`crux serve`)
- **Mandatory Bearer auth & hashed sessions:** `crux serve` refuses to start without a Host passphrase (`CRUX_SERVER_TOKEN` env var or auto-generated owner-only `~/.crux/server.token`). Client machines authenticate via `POST /api/auth/login` (`crux login`) to receive a per-device session token stored in `~/.crux/session.token` (`0600`). Only **SHA-256 hashes** of session tokens are stored in SQLite (`sessions` table), bounded by `session_ttl_days` (default `30`), and revocable via `POST /api/auth/logout` (`crux logout`). Tokens are compared in constant time.
- **Abuse controls:** Built-in fixed-window rate limiter (`429 Too Many Requests` with `Retry-After`) and request body size limit (`413 Payload Too Large`).
- **Mode B privacy:** Remote clients run 0-token distillation, AST skeletonization, and static/CVE scanning locally, transmitting redacted code nodes **without** `abs_path`. Receipt verification runs locally on the client disk.
- **Zero-retention logs & `--ephemeral`:** Daemon logs record job metadata only (never source code, briefs, or secrets). With `--ephemeral`, reports remain strictly in memory and are deleted after the first retrieval (subsequent reads return `410 Gone`).

### 4. MCP 3-Layer Guardrails (`UE-01`–`UE-07`) & Silent `stdout`
- **Root lock (`UE-02`):** Canonical target paths escaping the locked project root are blocked immediately, and `get_scan_status` / `get_report` enforce `project_id + actor` ownership.
- **Conditional confirmation gate (`UE-01`, `UE-03`, `UE-04`, `UE-05`):** Safe local scans proceed without friction. Missing `.git`, oversized scopes, Cloud routing (evaluated per `route`), or stale state docs require explicit confirmation with a `dry_run_token`.
- **Silent `stdout`:** In `crux mcp` mode, banners and logs are never emitted to `stdout`, preventing JSON-RPC framing corruption.

### 5. 0-Token Receipt Verifier
- Every finding and test case with an `evidence` block is checked against real local files (`file`, line range, and snippet). Hallucinated citations are tagged `[UNVERIFIED]`.
- Reports default to compact Markdown (`.md`) backed by intermediate JSON (`.json`)—minimizing token overhead when humans or AI agents inspect findings.

### 6. Transport Security Note
When binding `crux serve` to a non-loopback interface, always place it behind TLS termination, Tailscale, WireGuard, or an SSH tunnel.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** on the repository (or contact the maintainer directly through the repository's private security channel).

Please include:
1. A clear description of the vulnerability and potential impact.
2. Minimal steps to reproduce (or a proof of concept using dummy data).
3. Affected version, OS, and execution mode (`cli`, `mcp`, or `serve`).

We aim to acknowledge reports within **72 hours** and share a remediation plan or patch timeline once triaged.
