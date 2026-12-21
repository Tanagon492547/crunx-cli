# CRUX

**Self-Hosted Local AI Gateway & State-Driven DevSecOps Orchestrator**

[![CI](https://github.com/Tanagon492547/crunx-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/Tanagon492547/crunx-cli/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021%20Edition-orange.svg)](https://www.rust-lang.org/)
[![Offline-First](https://img.shields.io/badge/Reports-100%25%20Offline-success.svg)](SECURITY.md)

[English Guide](#english-guide) | [คู่มือการใช้งานภาษาไทย](#คู่มือการใช้งานฉบับสมบูรณ์-ภาษาไทย)

> **TL;DR — เริ่มใช้งานใน 2 คำสั่ง**
> - **เครื่องเดียว (Standalone):** `crux init` → `crux scan --diff`
> - **เครื่องแม่ (Host Server):** `crux init` *(สุ่มรหัสให้เอง)* → `crux serve --host 0.0.0.0 --ephemeral`
> - **เครื่องลูก (Client PC):** `crux login http://<HOST_IP>:4815` → `crux scan --diff`
> - **อัปเกรดการ์ดจอ/RAM?:** `crux init --rescan-hardware`
> - **งงหรือติดขั้นตอน?** พิมพ์ **`crux help`** หรือ **`crux doctor`** ได้ตลอดเวลา

---

## English Guide

CRUX cuts recurring LLM token spend on security reviews, test-case generation, and cold-start context loading. It runs 0-token pre-filtering, static/CVE scanning, AST skeletonization, and receipt verification locally—then routes only minimal, redacted micro-tasks to your local GPU (Ollama, LM Studio, llama.cpp, vLLM) or optional Cloud providers (OpenRouter, Anthropic, Gemini).

### Core Pillars

- **Frugal-First, Scale-Anywhere:** Runs safely on a 4 GB VRAM laptop (single FIFO queue with anti-deadlock slot 0) and scales to 2–5 concurrent workers on higher-spec GPUs via `DynamicResourceGuard` (live RAM/VRAM pre-flight checks with 1s probe caching). `crux init` auto-tunes `ram_headroom_percent` and `timeout_sec` (`600s` local default, editable in `~/.crux/config.toml`; re-tune anytime with `crux init --rescan-hardware`), backed by 4-layer large-scan timeout resilience (activity-based server reclaim, sliding client progress deadline, chunk retry with partial report preservation, and `max_chunks_per_job = 30`).
- **0-Token First & Evidence-Backed:** Distills project state docs, extracts 5-language `tree-sitter` AST skeletons (Rust, TS/TSX, JS, Python, Go) plus 18 extended source extensions (`.vue`, `.svelte`, `.astro`, `.php`, `.java`, `.kt`, `.kts`, `.cs`, `.dart`, `.rb`, `.swift`, `.c`, `.cc`, `.cpp`, `.h`, `.hpp`, `.sql`, `.sh`), auto-ignores generated/declaration files (`**/*.gen.{ts,js}`, `**/*.generated.{ts,js}`, `**/*.d.ts`), runs `semgrep`/`gitleaks`/`osv` (with built-in lockfile + OSV.dev fallback), and verifies LLM citations on disk with 2-pass auto-line relocation (`[UNVERIFIED]` badge when AI hallucinates).
- **Provider-Agnostic Smart Routing:** Route `summarize`, `scan`, and `deep-audit` independently across local OpenAI-compatible servers, Anthropic (`x-api-key`), and Gemini (`x-goog-api-key` header only).
- **Multi-Interface & Zero-Leak Isolation:** One Rust core powering CLI (`crux`), Async MCP `stdio` server (`crux mcp` with 3-Layer Guardrails `UE-01`–`UE-07`, Remote Host `server_url` support, and actionable `"guidance"` in `get_scan_status`), and a Zero-Retention Team HTTP daemon (`crux serve` with Bearer auth, dedicated poll rate limiter, and `--ephemeral` single-read mode).

### How It Works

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
    VER --> REP["Isolated .md / .json (UE-06)"]
    VER --> LED["Token Ledger (crux stats)"]
```

### Verified Benchmarks

#### 1. 0-Token Pre-Filter (`crux scan src/cli/init.rs --dry-run --deep`)

| Metric | Value |
| :--- | ---: |
| Files inspected (Hop 0 full + Hop 1–2 AST skeletons) | 7 files |
| State invariants extracted | 5 invariants (2 redactions) |
| Planned micro-tasks | 2 (`security`, `test`) |
| Raw context tokens (before distill/skeleton) | **10,772 tokens** |
| Prompt tokens after 0-token distill + skeleton | **3,103 tokens** |
| **Tokens saved before calling any LLM** | **7,669 tokens (~71.2%)** |
| Target context budget | 6,144 tokens (`WITHIN BUDGET`) |

#### 2. Live Local GPU Run (`crux scan src/fs_perm.rs --focus security`)

Measured on an RTX 3050 Ti Laptop GPU (4 GB VRAM) using `qwen2.5-coder:7b` via local Ollama (outputs compact `.md` + intermediate `.json` so AI agents spend minimal tokens reading reports):

| Metric | Value |
| :--- | ---: |
| Raw context tokens | **5,315 tokens** |
| Prompt tokens sent | **2,677 tokens** |
| Completion tokens | 556 tokens |
| **Distill / skeleton saved** | **2,638 tokens (~49.6%)** |
| **Estimated Cloud tokens saved** | **5,871 tokens** |
| Findings / Receipt Verifier | 1 × `P2` (`SEC-01`, tagged `[UNVERIFIED]` automatically) |
| Duration | 118.5 s |

### Installation & Quickstart

#### Option 1: One-Line Installer (No Git, No Rust, No Node)

*Windows (PowerShell):*
```powershell
irm https://raw.githubusercontent.com/Tanagon492547/crunx-cli/main/install.ps1 | iex
```

*Linux / macOS:*
```bash
curl -fsSL https://raw.githubusercontent.com/Tanagon492547/crunx-cli/main/install.sh | sh
```

#### Option 2: npm (No Git, No Rust)

```bash
npm install -g @tanagon2547/crunx-cli
```

#### Option 3: Build from Source (Rust stable)

```bash
# Build optimized release binary (target/release/crux or crux.exe)
cargo build --release

# Or install globally into Cargo bin
cargo install --path .
```

```bash
# 1. Detect CPU/RAM/VRAM and generate ~/.crux/config.toml
crux init

# 2. Check config, live Pre-Flight RAM/VRAM, routing, providers & scanners
crux doctor

# 3. Preview exact token budget & micro-tasks (0 LLM tokens)
crux scan src/cli/init.rs --dry-run

# 4. Run a scan and save a token-efficient Markdown report (+ .json)
crux scan src/cli/init.rs

# 5. Read the latest isolated Markdown report (or convert .json -> .md at 0 LLM tokens)
crux report latest

# 6. Inspect your Token Ledger savings & project leaderboard
crux stats
crux stats --leaderboard --days 30
```

### CLI Command Reference

Global flags accepted before or after any subcommand: `--quiet` (`-q`), `--actor <NAME>`, `--root <PATH>`.

| Command | Description |
| :--- | :--- |
| `crux init [--force] [--rotate-token] [--rescan-hardware]` | Scan CPU/RAM/GPU VRAM, auto-tune `ram_headroom_percent` & `timeout_sec`, initialize `~/.crux/config.toml`, and auto-generate `~/.crux/server.token`. Use `--rescan-hardware` to refresh tuning only without touching models, routing, or Host key. |
| `crux login <SERVER_URL>` | Log in to a remote CRUX Host, receive a session token (`session_ttl_days`), and save it automatically (`~/.crux/session.token`). |
| `crux logout` | Revoke the active remote session and reset `server_url`. |
| `crux doctor` | Run diagnostics: hardware, live Pre-Flight RAM/VRAM, config/secret rules, routing, provider reachability, `UE-06` hygiene, SQLite queue, and static/CVE scanners. |
| `crux scan [TARGET]` | Hybrid 0-token + AI scan (`--diff`, `--dry-run`, `--focus all\|security\|test\|perf`, `--route scan\|deep-audit\|summarize`, `--deep`, `--format md\|json`, `--ephemeral`). |
| `crux status [JOB_ID]` | Inspect job progress, chunk checkpoints, or `waiting_resources` status. |
| `crux queue [--all]` | View strict FIFO queue (scoped to the current project by default). |
| `crux cancel <JOB_ID>` | Cancel a queued or running job. |
| `crux report [latest\|JOB_ID]` | Read isolated `.md` / `.json` reports (token-efficient Markdown, with on-demand `.json` → `.md` conversion at 0 tokens). |
| `crux stats` | View Token Ledger savings (`--me`, `--leaderboard`, `--days <N\|all>`, `--all`). |
| `crux serve` | Start the self-hosted Team HTTP daemon (`--host`, `--port`, `--ephemeral`; uses `~/.crux/server.token` or env `CRUX_SERVER_TOKEN`, with dedicated poll rate limiter). |
| `crux mcp` | Start the async MCP server over `stdio` (strictly silent `stdout` for non-JSON-RPC; supports Remote Host `server_url` and returns actionable `"guidance"` in `get_scan_status`). |

### Configuration, Smart Routing, MCP & Team Daemon

Validated templates are included in [`examples/`](examples/):

- [`examples/config.example.toml`](examples/config.example.toml) — Machine config (`~/.crux/config.toml`)
- [`examples/.crux.example.toml`](examples/.crux.example.toml) — Project config (`.crux.toml`)
- [`examples/mcp.example.json`](examples/mcp.example.json) — MCP client setup (`crux mcp`)

```toml
[routing]
summarize  = "local_main"
scan       = "local_main"
deep_audit = "claude_deep"
```

```bash
# Host Server (auto-generates ~/.crux/server.token on `crux init`; env CRUX_SERVER_TOKEN still overrides)
crux init
crux serve --host 0.0.0.0 --port 4815 --ephemeral

# Client PC (web-style login — stores session token automatically until `session_ttl_days` expires)
crux login http://<HOST_IP>:4815
crux scan --diff
```

On high-spec multi-worker Ollama hosts (`concurrency > 1`), set `OLLAMA_NUM_PARALLEL=<concurrency>` on the Ollama server; `crux doctor` and `crux serve` automatically remind you if it is unset or lower.

---

## คู่มือการใช้งานฉบับสมบูรณ์ (ภาษาไทย)

### 1. ความต้องการของระบบและการติดตั้ง

**สิ่งที่ต้องมี:**
- **Rust (stable)** สำหรับ build จากซอร์สโค้ด
- **Local LLM Server** อย่างใดอย่างหนึ่ง เช่น [Ollama](https://ollama.com/) (ค่าเริ่มต้น `http://127.0.0.1:11434/v1`), LM Studio, llama.cpp หรือ vLLM
- *(ไม่บังคับ)* เครื่องมือ static scan: `semgrep`, `gitleaks`, `osv-scanner` — หากยังไม่ติดตั้ง CRUX จะข้ามให้อัตโนมัติอย่างสุภาพ และยังมีตัวอ่าน lockfile (`Cargo.lock`, `package-lock.json`, `requirements.txt`, `go.mod`) ยิง OSV.dev API แบบ 0 Token ให้ในตัว

**วิธีที่ 1 — ติดตั้งบรรทัดเดียว (แนะนำ! ไม่ต้องมี Git, Rust หรือ Node):**

*Windows (PowerShell):*
```powershell
irm https://raw.githubusercontent.com/Tanagon492547/crunx-cli/main/install.ps1 | iex
```

*Linux / macOS:*
```bash
curl -fsSL https://raw.githubusercontent.com/Tanagon492547/crunx-cli/main/install.sh | sh
```

**วิธีที่ 2 — ติดตั้งผ่าน npm (ไม่ต้องมี Git หรือ Rust):**
```bash
npm install -g @tanagon2547/crunx-cli
```

**วิธีที่ 3 — ติดตั้งจากซอร์สโค้ด (สำหรับนักพัฒนาที่มี Rust):**

*Windows (PowerShell):*
```powershell
cargo build --release
# ไฟล์โปรแกรมอยู่ที่ .\target\release\crux.exe

# หรือติดตั้งให้เรียกใช้คำสั่ง `crux` ได้จากทุกโฟลเดอร์
cargo install --path .
```

*Linux / macOS:*
```bash
cargo build --release
# ไฟล์โปรแกรมอยู่ที่ ./target/release/crux

# หรือติดตั้งให้เรียกใช้คำสั่ง `crux` ได้จากทุกโฟลเดอร์
cargo install --path .
```

---

### 2. เริ่มต้นใช้งานครั้งแรกใน 3 นาที

```bash
# ขั้นที่ 1: สแกน CPU / RAM / GPU VRAM แล้วสร้างไฟล์ ~/.crux/config.toml
crux init

# ขั้นที่ 2: ตรวจสอบความพร้อมทั้งระบบ (Hardware, Pre-Flight, Provider, Routing, UE-06, Queue, Scanners)
crux doctor

# ขั้นที่ 3: ทดลองคำนวณงบ Token และแผนงานแบบไม่เรียก LLM (0 Token)
crux scan src/cli/init.rs --dry-run
```

> **อ่านผล `--dry-run` อย่างไร:**
> CRUX จะแสดง `Route` (Local หรือ Cloud), จำนวนไฟล์แยก Hop 0 (โค้ดเต็ม) / Hop 1–2 (AST skeleton ที่ตัด function body ทิ้ง), จำนวน `invariants` ที่สกัดได้, และตัวเลข `raw -> saved via distill/skeleton` เทียบกับงบ `6144 tokens` ก่อนตัดสินใจยิงเข้า LLM จริง

---

### 3. คำสั่งสแกนที่ใช้บ่อยในชีวิตประจำวัน

```bash
# สแกนไฟล์หรือโฟลเดอร์ที่เจาะจง
crux scan src/auth.rs

# สแกนเฉพาะไฟล์ที่แก้ไขล่าสุดใน Git (ประหยัด Token และเวลาที่สุด)
crux scan --diff

# เจาะจงโฟกัสการสแกน (all | security | test | perf)
crux scan src/auth.rs --focus security
crux scan src/auth.rs --focus test

# ส่งออกเป็น Markdown (.md) แบบกระชับ (ค่าเริ่มต้น — ประหยัด Token เวลา AI/คน นำไปอ่านต่อ)
crux scan src/auth.rs --format md
# หรือส่งออกเป็น JSON กลางสำหรับ tool อื่น:
crux scan src/auth.rs --format json

# สแกนแบบชั่วคราว (ไม่เขียนไฟล์รายงานและไม่ลง SQLite ค้างไว้บนดิสก์)
crux scan src/auth.rs --ephemeral

# สลับไปใช้โมเดลสำหรับงานวิเคราะห์ลึกตาม [routing].deep_audit
crux scan src/auth.rs --deep
# หรือระบุ role ตรง ๆ: --route scan | --route deep-audit | --route summarize

# โหมดเงียบ (ปิดมาสคอตและกรอบตกแต่ง เหมาะใช้ร่วมกับ script / CI)
crux --quiet scan src/auth.rs --format json --ephemeral
```

---

### 4. การดูรายงาน, จัดการคิว และวัดยอดประหยัด Token

**ดูรายงาน (แยกเก็บนอก Git repo ที่ `~/.crux/reports/<project-slug>-<hash8>/<actor>/`):**
```bash
crux report latest                  # อ่าน/แปลงรายงาน Markdown ล่าสุดของโปรเจกต์ปัจจุบัน (0 Token!)
crux report latest --format json    # อ่านข้อมูล JSON กลาง
crux report <JOB_ID>                # อ่านรายงาน Markdown ย้อนหลังตาม Job ID
crux report --all                   # ดูรายชื่อโฟลเดอร์โปรเจกต์ทั้งหมดที่มีรายงาน
```

**วัดความประหยัด (Token Ledger):**
```bash
crux stats                          # สรุปยอดของตัวเองในโปรเจกต์ปัจจุบัน (30 วันล่าสุด)
crux stats --me --days 7            # ดูย้อนหลัง 7 วัน (หรือ --days all)
crux stats --leaderboard            # จัดอันดับสายประหยัดในโปรเจกต์ปัจจุบัน
crux stats --leaderboard --all      # จัดอันดับรวมทุกโปรเจกต์
```

**จัดการคิว FIFO:**
```bash
crux queue          # ดูคิวของโปรเจกต์ปัจจุบัน
crux queue --all    # ดูคิวรวมทุกโปรเจกต์
crux status         # ดูสถานะงานล่าสุด (หรือระบุ crux status <JOB_ID>)
crux cancel <JOB_ID>
```

---

### 5. การตั้งค่า Config 2 ชั้น และเพิ่ม Cloud Provider (Anthropic / Gemini)

CRUX แยกการตั้งค่าเป็น 2 ไฟล์:
1. **`~/.crux/config.toml` (Machine Config — ส่วนตัว ห้าม commit):** เก็บข้อมูลเครื่อง, คิว, provider, routing และ server (ดูตัวอย่างที่ [`examples/config.example.toml`](examples/config.example.toml))
2. **`.crux.toml` (Project Config — แชร์กับทีมได้):** เก็บ `state_files`, `identity`, `graph.ignore`, `scanners` และ `cve_offline_only` (ดูตัวอย่างที่ [`examples/.crux.example.toml`](examples/.crux.example.toml))

> **กฎเหล็กด้านความปลอดภัย (Secret Shield):**
> ห้ามวาง API Key ดิบในไฟล์ `.toml` เด็ดขาด (CRUX จะบล็อกทันที) ให้ระบุเป็นชื่อ Environment Variable (`api_key_env`) แบบ `UPPER_SNAKE_CASE` เท่านั้น
> สำหรับ Gemini CRUX จะส่งคีย์ผ่าน Header `x-goog-api-key` เท่านั้น (ไม่แนบ `?key=` ใน URL)

**ตัวอย่างการตั้ง Environment Variable:**

*Windows (PowerShell):*
```powershell
$env:ANTHROPIC_API_KEY = "<your-anthropic-key>"
$env:GEMINI_API_KEY    = "<your-gemini-key>"
```

*Linux / macOS (Bash / Zsh):*
```bash
export ANTHROPIC_API_KEY="<your-anthropic-key>"
export GEMINI_API_KEY="<your-gemini-key>"
```

---

### 6. การเชื่อมเข้ากับ AI Agent ผ่าน MCP (`crux mcp`)

นำคอนฟิกจาก [`examples/mcp.example.json`](examples/mcp.example.json) ไปวางใน MCP Client ของคุณ (เช่น Claude Code หรือ `agy` CLI):

```json
{
  "mcpServers": {
    "crux": {
      "command": "crux",
      "args": ["mcp", "--root", "/path/to/your/project"]
    }
  }
}
```

**Tools ที่เปิดให้ AI Agent เรียกใช้ (4 ตัว):**
1. `get_project_brief` (0 Token) — ย่อ state docs, ดึง invariants และเช็ก state drift
2. `start_scan` — ส่งงานสแกนแบบ async คืน `job_id` + บัตรคิวทันที (ไม่ติด Timeout)
3. `get_scan_status` — ติดตามความคืบหน้า (ล็อกเฉพาะ `project_id` + `actor` เดียวกัน) พร้อมแนบฟิลด์ `"guidance"` แนะนำวิธีแก้เมื่อ `failed` หรือ `waiting_resources`
4. `get_report` — ดึงรายงาน `.md` หรือ `.json` (ล็อกสิทธิ์ข้ามโปรเจกต์/ข้ามผู้ใช้)

> **โหมดเครื่องลูกผ่าน MCP:** หากเครื่องลูกทำ `crux login <HOST_URL>` ไว้แล้ว ตัว `crux mcp` จะส่งงานสแกนไปให้เครื่องแม่ประมวลผลผ่าน `server_url` ให้อัตโนมัติ (เหมาะสำหรับ Cursor / Claude Code / Antigravity บนเครื่องที่ไม่มี GPU)

**ด่านดักความผิดพลาดอัตโนมัติ (`UE-01`–`UE-07`):**
- `UE-01` เปิดผิดโฟลเดอร์ (ไม่มี `.git`) → เตือนยืนยันพร้อมลิสต์ repo ย่อย
- `UE-02` path หลุดออกนอกโปรเจกต์หรือข้ามคน → บล็อกทันที (`ACCESS_DENIED`)
- `UE-03` งานใหญ่เกิน threshold → แสดง `--dry-run` แนะนำให้ใช้ `--diff`
- `UE-04` `route` ที่เลือกชี้ไป Cloud API → เตือนก่อนเสียเงินพร้อม `dry_run_token`
- `UE-05` state docs เก่ากว่า `git log` → เสนอให้พ่วง `--diff`
- `UE-06` `reports_dir` อยู่ใน Git repo โดยไม่ ignore → ปฏิเสธการเขียน
- `UE-07` กดสั่งสแกนซ้ำรัว ๆ → Dedupe คืน `job_id` เดิม

---

### 7. การเปิดใช้งานแบบทีม (`crux serve` & `crux login` — เหมือน Login บนเว็บ)

**เครื่องแม่ (ตั้งครั้งเดียว):**
```powershell
crux init                                     # สร้าง config + สุ่ม Host Passphrase ลง ~/.crux/server.token ให้อัตโนมัติ
crux serve --host 0.0.0.0 --port 4815 --ephemeral
```
*(หากต้องการเปลี่ยนรหัส Host ใหม่ ให้รัน `crux init --rotate-token` หรือหากอัปเกรดการ์ดจอ/RAM ให้รัน `crux init --rescan-hardware` เพื่อจูนค่าใหม่โดยไม่กระทบโมเดล `[routing]` หรือ `server.token` เดิม)*

> **ข้อแนะนำสำหรับ Server สเปกสูง (`concurrency > 1`):**
> ตั้ง `OLLAMA_NUM_PARALLEL=<จำนวนคิว>` บนเครื่องที่รัน Ollama เพื่อให้ทำงานขนานกันจริง (คำสั่ง `crux doctor` และ `crux serve` จะแจ้งเตือนให้หากยังไม่ได้ตั้ง)
> หาก bind ออกนอกเครื่อง (`0.0.0.0` หรือ IP วง LAN) ควรวางหลัง Tailscale, WireGuard หรือ SSH Tunnel เพื่อความปลอดภัย

**เครื่องลูก (Login ครั้งเดียว ใช้ได้ยาวตาม `session_ttl_days = 30`):**
```powershell
crux login http://<IP_เครื่องแม่>:4815
```
1. ระบบจะถามรหัส Host Passphrase (จากไฟล์ `~/.crux/server.token` บนเครื่องแม่)
2. เครื่องแม่จะออก **Session Token เฉพาะเครื่องลูก** พร้อมวันหมดอายุ (เก็บเฉพาะ SHA-256 hash ลง SQLite)
3. เครื่องลูกจะบันทึก `server_url` และเก็บ Session Token ลง `~/.crux/session.token` (`0600`) ให้อัตโนมัติ — **ไม่ต้องเขียน PowerShell ตั้ง env var เองอีกแล้ว!**
4. จากนั้นใช้ `crux queue` และ `crux scan --diff` ได้ทุกเมื่อ และใช้ `crux logout` เมื่อต้องการยกเลิก session

*(หมายเหตุ: ยังรองรับ override ด้วย env `CRUX_SERVER_TOKEN` สำหรับ CI/Docker เหมือนเดิม 100%)*

---

### 8. การแก้ปัญหาที่พบบ่อย (Troubleshooting)

| อาการ / ข้อความแจ้งเตือน | วิธีแก้ |
| :--- | :--- |
| `crux doctor` แจ้ง `local_main OFFLINE` | เปิด Ollama (`ollama serve`) และตรวจว่ามีโมเดลตรงกับ config (`ollama list`) |
| `Server auth token missing` | รัน `crux init` เพื่อสุ่ม `~/.crux/server.token` ให้อัตโนมัติ (หรือตั้ง env var `CRUX_SERVER_TOKEN`) |
| `provider_timeout` / `provider_unreachable` | เพิ่ม `timeout_sec` ใน Host `~/.crux/config.toml` (ค่าเริ่มต้น local `600s`), ลดขอบเขตด้วย `--focus security` หรือตรวจว่า `ollama serve` ทำงานอยู่บนเครื่องแม่ |
| `UE-06 Zero-Leak Guard: reports_dir is inside Git repository` | เปลี่ยน `reports_dir` ไปนอก repo (ค่าเริ่มต้น `~/.crux/reports`) หรือเพิ่มลง `.gitignore` |
| เจอป้าย `` `[UNVERIFIED]` `` ในรายงาน | ปกติของ 0-Token Receipt Verifier — AI อ้างบรรทัดหรือ snippet ไม่ตรงไฟล์จริงบนดิสก์ ให้กดเช็กจุดนั้นด้วยตนเองก่อนเชื่อ |
| ต้องการใช้งานแบบออฟไลน์ 100% (ไม่ยิง OSV.dev API) | ตั้ง env `CRUX_OFFLINE=1` หรือใส่ `cve_offline_only = true` ใน `.crux.toml` |
| สถานะคิวค้างที่ `waiting_resources (...)` | `DynamicResourceGuard` ชะลอคิวชั่วคราวพร้อมแจ้งเหตุผล RAM/VRAM จริง — ปิดโปรแกรมหนัก, รัน `crux init --rescan-hardware` หรือลด `ram_headroom_percent` ใน `~/.crux/config.toml` |

---

## Security & License

- อ่านรายละเอียดสถาปัตยกรรมความปลอดภัย, Zero-Leak `UE-06`, Secret Shield และการแจ้งช่องโหว่ได้ที่ [SECURITY.md](SECURITY.md)
- เผยแพร่ภายใต้สัญญาอนุญาต [MIT License](LICENSE)
