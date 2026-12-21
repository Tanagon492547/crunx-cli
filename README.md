# CRUX

**Self-Hosted Local AI Gateway & State-Driven DevSecOps Orchestrator**

[![CI](https://github.com/Tanagon492547/crunx-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/Tanagon492547/crunx-cli/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021%20Edition-orange.svg)](https://www.rust-lang.org/)
[![Offline-First](https://img.shields.io/badge/Reports-100%25%20Offline-success.svg)](SECURITY.md)

[English Guide](#english-guide) | [คู่มือการใช้งานภาษาไทย](#คู่มือการใช้งานฉบับสมบูรณ์-ภาษาไทย)

---

## English Guide

CRUX cuts recurring LLM token spend on security reviews, test-case generation, and cold-start context loading. It runs 0-token pre-filtering, static/CVE scanning, AST skeletonization, and receipt verification locally—then routes only minimal, redacted micro-tasks to your local GPU (Ollama, LM Studio, llama.cpp, vLLM) or optional Cloud providers (OpenRouter, Anthropic, Gemini).

### Core Pillars

- **Frugal-First, Scale-Anywhere:** Runs safely on a 4 GB VRAM laptop (single FIFO queue with anti-deadlock slot 0) and scales to 2–5 concurrent workers on higher-spec GPUs via `DynamicResourceGuard` (live RAM/VRAM pre-flight checks with 1s probe caching).
- **0-Token First & Evidence-Backed:** Distills project state docs, extracts 5-language `tree-sitter` AST skeletons (Rust, TS/TSX, JS, Python, Go), runs `semgrep`/`gitleaks`/`osv` (with built-in lockfile + OSV.dev fallback), and verifies LLM citations on disk (`[UNVERIFIED]` badge when AI hallucinates).
- **Provider-Agnostic Smart Routing:** Route `summarize`, `scan`, and `deep-audit` independently across local OpenAI-compatible servers, Anthropic (`x-api-key`), and Gemini (`x-goog-api-key` header only).
- **Multi-Interface & Zero-Leak Isolation:** One Rust core powering CLI (`crux`), Async MCP `stdio` server (`crux mcp` with 3-Layer Guardrails `UE-01`–`UE-07`), and a Zero-Retention Team HTTP daemon (`crux serve` with Bearer auth, rate limiting, and `--ephemeral` single-read mode).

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

Requires Rust stable (`rustc` / `cargo`).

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
| `crux init [--force]` | Scan CPU/RAM/GPU VRAM and initialize `~/.crux/config.toml`. |
| `crux doctor` | Run diagnostics: hardware, live Pre-Flight RAM/VRAM, config/secret rules, routing, provider reachability, `UE-06` hygiene, SQLite queue, and static/CVE scanners. |
| `crux scan [TARGET]` | Hybrid 0-token + AI scan (`--diff`, `--dry-run`, `--focus all\|security\|test\|perf`, `--route scan\|deep-audit\|summarize`, `--deep`, `--format md\|json`, `--ephemeral`). |
| `crux status [JOB_ID]` | Inspect job progress, chunk checkpoints, or `waiting_resources` status. |
| `crux queue [--all]` | View strict FIFO queue (scoped to the current project by default). |
| `crux cancel <JOB_ID>` | Cancel a queued or running job. |
| `crux report [latest\|JOB_ID]` | Read isolated `.md` / `.json` reports (token-efficient Markdown, with on-demand `.json` → `.md` conversion at 0 tokens). |
| `crux stats` | View Token Ledger savings (`--me`, `--leaderboard`, `--days <N\|all>`, `--all`). |
| `crux serve` | Start the self-hosted Team HTTP daemon (`--host`, `--port`, `--ephemeral`; requires `CRUX_SERVER_TOKEN`). |
| `crux mcp` | Start the async MCP server over `stdio` (strictly silent `stdout` for non-JSON-RPC). |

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
# Team Daemon (mandatory Bearer auth even on 127.0.0.1)
export CRUX_SERVER_TOKEN="<your-random-token>"   # PowerShell: $env:CRUX_SERVER_TOKEN = "<your-random-token>"
crux serve --host 127.0.0.1 --port 4815 --ephemeral
```

On high-spec multi-worker Ollama hosts (`concurrency > 1`), set `OLLAMA_NUM_PARALLEL=<concurrency>` on the Ollama server; `crux doctor` and `crux serve` automatically remind you if it is unset or lower.

---

## คู่มือการใช้งานฉบับสมบูรณ์ (ภาษาไทย)

### 1. ความต้องการของระบบและการติดตั้ง

**สิ่งที่ต้องมี:**
- **Rust (stable)** สำหรับ build จากซอร์สโค้ด
- **Local LLM Server** อย่างใดอย่างหนึ่ง เช่น [Ollama](https://ollama.com/) (ค่าเริ่มต้น `http://127.0.0.1:11434/v1`), LM Studio, llama.cpp หรือ vLLM
- *(ไม่บังคับ)* เครื่องมือ static scan: `semgrep`, `gitleaks`, `osv-scanner` — หากยังไม่ติดตั้ง CRUX จะข้ามให้อัตโนมัติอย่างสุภาพ และยังมีตัวอ่าน lockfile (`Cargo.lock`, `package-lock.json`, `requirements.txt`, `go.mod`) ยิง OSV.dev API แบบ 0 Token ให้ในตัว

**ติดตั้งจากซอร์สโค้ด:**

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
3. `get_scan_status` — ติดตามความคืบหน้า (ล็อกเฉพาะ `project_id` + `actor` เดียวกัน)
4. `get_report` — ดึงรายงาน `.md` หรือ `.json` (ล็อกสิทธิ์ข้ามโปรเจกต์/ข้ามผู้ใช้)

**ด่านดักความผิดพลาดอัตโนมัติ (`UE-01`–`UE-07`):**
- `UE-01` เปิดผิดโฟลเดอร์ (ไม่มี `.git`) → เตือนยืนยันพร้อมลิสต์ repo ย่อย
- `UE-02` path หลุดออกนอกโปรเจกต์หรือข้ามคน → บล็อกทันที (`ACCESS_DENIED`)
- `UE-03` งานใหญ่เกิน threshold → แสดง `--dry-run` แนะนำให้ใช้ `--diff`
- `UE-04` `route` ที่เลือกชี้ไป Cloud API → เตือนก่อนเสียเงินพร้อม `dry_run_token`
- `UE-05` state docs เก่ากว่า `git log` → เสนอให้พ่วง `--diff`
- `UE-06` `reports_dir` อยู่ใน Git repo โดยไม่ ignore → ปฏิเสธการเขียน
- `UE-07` กดสั่งสแกนซ้ำรัว ๆ → Dedupe คืน `job_id` เดิม

---

### 7. การเปิดใช้งานแบบทีม (`crux serve` & Remote CLI Mode B)

**เครื่อง Server (มี GPU แรงกลางทีม):**
```powershell
# PowerShell (บังคับตั้ง CRUX_SERVER_TOKEN เสมอ แม้ bind 127.0.0.1)
$env:CRUX_SERVER_TOKEN = "<your-random-token>"
crux serve --host 127.0.0.1 --port 4815 --ephemeral
```

> **ข้อแนะนำสำหรับ Server สเปกสูง (`concurrency > 1`):**
> ตั้ง `OLLAMA_NUM_PARALLEL=<จำนวนคิว>` บนเครื่องที่รัน Ollama เพื่อให้ทำงานขนานกันจริง (คำสั่ง `crux doctor` และ `crux serve` จะแจ้งเตือนให้หากยังไม่ได้ตั้ง)
> หาก bind ออกนอกเครื่อง (`0.0.0.0` หรือ IP วง LAN) ควรวางหลัง Tailscale, WireGuard หรือ SSH Tunnel เพื่อความปลอดภัย

**เครื่องลูก (Client):**
1. เพิ่ม `server_url = "http://<host>:4815"` ใน `~/.crux/config.toml`
2. ตั้ง `CRUX_SERVER_TOKEN` ค่าเดียวกับ Server ใน Environment Variable
3. รัน `crux scan` และ `crux queue` ตามปกติ — ระบบจะสลับเป็น **Remote Mode B** อัตโนมัติ (เซ็นเซอร์ข้อมูลและตัด `abs_path` ฝั่งเครื่องลูกก่อนส่ง แล้วตรวจ Receipt Verifier กับไฟล์จริงบนเครื่องลูกหลังรับผล)

---

### 8. การแก้ปัญหาที่พบบ่อย (Troubleshooting)

| อาการ / ข้อความแจ้งเตือน | วิธีแก้ |
| :--- | :--- |
| `crux doctor` แจ้ง `local_main OFFLINE` | เปิด Ollama (`ollama serve`) และตรวจว่ามีโมเดลตรงกับ config (`ollama list`) |
| `Server auth token missing: CRUX_SERVER_TOKEN` | ตั้ง env var `CRUX_SERVER_TOKEN` ก่อนรัน `crux serve` หรือโหมด Remote CLI |
| `UE-06 Zero-Leak Guard: reports_dir is inside Git repository` | เปลี่ยน `reports_dir` ไปนอก repo (ค่าเริ่มต้น `~/.crux/reports`) หรือเพิ่มลง `.gitignore` |
| เจอป้าย `` `[UNVERIFIED]` `` ในรายงาน | ปกติของ 0-Token Receipt Verifier — AI อ้างบรรทัดหรือ snippet ไม่ตรงไฟล์จริงบนดิสก์ ให้กดเช็กจุดนั้นด้วยตนเองก่อนเชื่อ |
| ต้องการใช้งานแบบออฟไลน์ 100% (ไม่ยิง OSV.dev API) | ตั้ง env `CRUX_OFFLINE=1` หรือใส่ `cve_offline_only = true` ใน `.crux.toml` |
| สถานะคิวค้างที่ `waiting_resources` | `DynamicResourceGuard` ชะลอการเปิดคิวใหม่ชั่วคราวเพราะ RAM หรือ VRAM ว่างต่ำกว่า headroom — รอสักครู่ระบบจะดึงงานต่อให้อัตโนมัติ |

---

## Security & License

- อ่านรายละเอียดสถาปัตยกรรมความปลอดภัย, Zero-Leak `UE-06`, Secret Shield และการแจ้งช่องโหว่ได้ที่ [SECURITY.md](SECURITY.md)
- เผยแพร่ภายใต้สัญญาอนุญาต [MIT License](LICENSE)
