# CRUX

**Self-Hosted Local AI Gateway & State-Driven DevSecOps Orchestrator**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021%20Edition-orange.svg)](https://www.rust-lang.org/)
[![Offline-First](https://img.shields.io/badge/Reports-100%25%20Offline-success.svg)](SECURITY.md)

CRUX cuts recurring LLM token spend on security reviews, test-case generation, and cold-start context loading. It runs 0-token pre-filtering, static/CVE scanning, AST skeletonization, and receipt verification locally—then routes only minimal, redacted micro-tasks to your local GPU (Ollama, LM Studio, llama.cpp, vLLM) or optional Cloud providers (OpenRouter, Anthropic, Gemini).

---

## Core Pillars

- **Frugal-First, Scale-Anywhere:** Runs safely on a 4 GB VRAM laptop (single FIFO queue with anti-deadlock slot 0) and scales to 2–5 concurrent workers on higher-spec GPUs via `DynamicResourceGuard` (live RAM/VRAM pre-flight checks with 1s probe caching).
- **0-Token First & Evidence-Backed:** Distills project state docs, extracts 5-language `tree-sitter` AST skeletons (Rust, TS/TSX, JS, Python, Go), runs `semgrep`/`gitleaks`/`osv` (with built-in lockfile + OSV.dev fallback), and verifies LLM citations on disk (`[UNVERIFIED]` badge when AI hallucinates).
- **Provider-Agnostic Smart Routing:** Route `summarize`, `scan`, and `deep-audit` independently across local OpenAI-compatible servers, Anthropic (`x-api-key`), and Gemini (`x-goog-api-key` header only).
- **Multi-Interface & Zero-Leak Isolation:** One Rust core powering CLI (`crux`), Async MCP `stdio` server (`crux mcp` with 3-Layer Guardrails `UE-01`–`UE-07`), and a Zero-Retention Team HTTP daemon (`crux serve` with Bearer auth, rate limiting, and `--ephemeral` single-read mode).

---

## How It Works

```mermaid
flowchart LR
    SRC["Repo / Git Diff"] --> DIST["0-Token Distiller + Redactor"]
    SRC --> AST["tree-sitter Graph (Hop 0-2)"]
    SRC --> STAT["0-Token Static & CVE Scanners"]
    DIST --> Q["SQLite FIFO Queue + DynamicResourceGuard"]
    AST --> Q
    STAT --> Q
    Q --> LLM["LlmProvider (Local / Anthropic / Gemini)"]
    LLM --> VER["0-Token Receipt Verifier"]
    VER --> REP["Isolated .md / .json / .html (UE-06)"]
    VER --> LED["Token Ledger (crux stats)"]
```

---

## Measured Token-Savings Benchmark (0-Token Pre-Filter)

Measured directly against this repository via `crux scan src/cli/init.rs --dry-run --deep` (0 LLM tokens consumed):

| Metric | Value |
| :--- | ---: |
| Files inspected (Hop 0 full + Hop 1–2 AST skeletons) | 7 files |
| State invariants extracted | 5 invariants (2 redactions) |
| Planned micro-tasks | 2 (`security`, `test`) |
| Raw context tokens (before distill/skeleton) | **10,772 tokens** |
| Prompt tokens after 0-token distill + skeleton | **3,103 tokens** |
| **Tokens saved before calling any LLM** | **7,669 tokens (~71.2%)** |
| Target context budget | 6,144 tokens (`WITHIN BUDGET`) |

Track ongoing savings across your team with `crux stats --me` and `crux stats --leaderboard`.

---

## Quickstart

### Build from Source

Requires Rust stable (`rustc` / `cargo`).

```bash
cargo build --release
# Binary is written to target/release/crux (target/release/crux.exe on Windows)
```

Or install into your Cargo bin directory:

```bash
cargo install --path .
```

### Initialize & Run Your First Scan

```bash
# 1. Detect CPU/RAM/VRAM and generate ~/.crux/config.toml
crux init

# 2. Verify config, live Pre-Flight resources, routing, provider health & scanners
crux doctor

# 3. Preview exact token budget & micro-tasks (0 LLM tokens)
crux scan src/cli/init.rs --dry-run

# 4. Run a scan and save an isolated offline HTML report
crux scan src/cli/init.rs --format html

# 5. Convert any saved JSON report to offline HTML on demand (0 LLM tokens)
crux report latest --format html

# 6. Inspect your Token Ledger savings & project leaderboard
crux stats
crux stats --leaderboard --days 30
```

---

## CLI Command Reference

| Command | Description |
| :--- | :--- |
| `crux init [--force]` | Scan CPU/RAM/GPU VRAM and initialize `~/.crux/config.toml`. |
| `crux doctor` | Run diagnostics: hardware, live Pre-Flight RAM/VRAM, config/secret rules, routing, provider reachability, `UE-06` hygiene, SQLite queue, and static/CVE scanners. |
| `crux scan [TARGET]` | Hybrid 0-token + AI scan (`--diff`, `--dry-run`, `--focus`, `--route`, `--deep`, `--format md\|json\|html`, `--ephemeral`). |
| `crux status [JOB_ID]` | Inspect job progress, chunk checkpoints, or `waiting_resources` status. |
| `crux queue [--all]` | View strict FIFO queue (scoped to the current project by default). |
| `crux cancel <JOB_ID>` | Cancel a queued or running job. |
| `crux report [latest\|JOB_ID]` | Read isolated `.md`/`.json`/`.html` reports (on-demand `.json` → `.html` conversion at 0 tokens). |
| `crux stats` | View Token Ledger savings (`--me`, `--leaderboard`, `--days <N\|all>`, `--all`). |
| `crux serve` | Start the self-hosted Team HTTP daemon (`--host`, `--port`, `--ephemeral`; requires `CRUX_SERVER_TOKEN`). |
| `crux mcp` | Start the async MCP server over `stdio` (strictly silent `stdout` for non-JSON-RPC). |

---

## Configuration Examples

Ready-to-use, test-validated templates live in [`examples/`](examples/):

- [`examples/config.example.toml`](examples/config.example.toml) — Machine config (`~/.crux/config.toml`) with local Ollama, Anthropic, Gemini, `[routing]`, `[hardware]`, and `[server]`.
- [`examples/.crux.example.toml`](examples/.crux.example.toml) — Shareable project config (`.crux.toml`) with `state_files`, `identity`, `graph`, and `scanners` (`semgrep`, `gitleaks`, `osv`, `cve_offline_only`).
- [`examples/mcp.example.json`](examples/mcp.example.json) — MCP client snippet exposing `get_project_brief`, `start_scan`, `get_scan_status`, and `get_report`.

### Smart Model Routing

Keep routine scans free on your local GPU while escalating deep audits only when needed:

```toml
[routing]
summarize  = "local_main"
scan       = "local_main"
deep_audit = "claude_deep"
```

Run `crux scan --deep` (shorthand for `--route deep-audit`). In MCP mode, guardrail `UE-04` checks the actual routed provider—so local `scan` jobs run smoothly while Cloud `deep-audit` jobs prompt for explicit confirmation with a `dry_run_token`.

### Team Daemon (`crux serve`)

```bash
# Mandatory Bearer auth (even on 127.0.0.1)
export CRUX_SERVER_TOKEN="<your-random-token>"   # PowerShell: $env:CRUX_SERVER_TOKEN = "<your-random-token>"
crux serve --host 127.0.0.1 --port 4815 --ephemeral
```

On client machines, set `server_url = "http://<host>:4815"` in `~/.crux/config.toml` and export the same `CRUX_SERVER_TOKEN`. `crux scan` and `crux queue` automatically switch to Remote Mode B (redacted context only, no `abs_path`, local receipt verification).

For high-spec multi-worker Ollama hosts (`concurrency > 1`), set `OLLAMA_NUM_PARALLEL=<concurrency>` on the Ollama server; `crux doctor` and `crux serve` automatically remind you if it is unset or lower than your configured concurrency.

---

## Security & Privacy

See [SECURITY.md](SECURITY.md) for the full threat model, Zero-Leak reporting (`UE-06`), multi-project isolation (`<slug>-<hash8>/<actor>/`), Secret Shield (`api_key_env`, `x-goog-api-key`), Zero-Retention logging, XSS-safe offline HTML rendering, and vulnerability reporting instructions.

## License

Licensed under the [MIT License](LICENSE).
