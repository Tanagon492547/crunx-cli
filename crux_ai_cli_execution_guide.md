# CRUX — AI CLI Execution & Architecture Guide

> **สำหรับ AI Coding Agent (Claude Code / `agy` CLI / Cline / OpenCode):**
> อ่านเอกสารนี้ให้ครบก่อนสร้างหรือแก้ไขโค้ดทุกครั้ง เอกสารนี้คือแหล่งความจริงเดียว (Single Source of Truth) สำหรับสถาปัตยกรรม, กฎเหล็กด้านความปลอดภัย, การดัก User Error, ระบบตรวจหลักฐาน (Receipt Verifier), ระบบวัดความประหยัด (Token Ledger) และแผนการพัฒนาทีละขั้นตอนของโปรเจกต์ **CRUX**

## 1. ภาพรวมโปรเจกต์และเป้าหมาย (Project Vision)

**CRUX** คือ **Self-Hosted Local AI Gateway & State-Driven DevSecOps Orchestrator** ที่พัฒนาด้วยภาษา **Rust**

* **ปัญหาที่แก้:** ลดการผลาญ Cloud Token รายสัปดาห์จากงานที่ทำซ้ำ ๆ (การร่าง Test Case ละเอียด, การสแกนความปลอดภัยพื้นฐาน, และอาการ Cold Start Context ที่ AI ต้องไล่อ่านทั้ง repo ใหม่ทุกครั้ง)
* **แนวคิดหลัก (Core Pillars):**
  1. **Frugal-First, Scale-Anywhere:** ออกแบบให้ทำงานรอดและเสถียรบนโน้ตบุ๊กสเปกเริ่มต้น (เช่น Windows / VRAM 4GB / RAM 32GB, Context 4K–8K, รับงานทีละ 1 คิว) และขยายเป็น 2–5 คิวพร้อมกันได้อัตโนมัติบนเครื่องสเปกสูง
  2. **0-Token First & Evidence-Backed (Hybrid DevSecOps):** ใช้เครื่องมือและ Parser แบบ 0 Token (State Distiller, `tree-sitter` Dependency Graph, Static Scanners) คัดกรองก่อนส่งเข้า LLM และใช้ **0-Token Receipt Verifier** ตรวจหลักฐานจริงบนดิสก์ก่อนออกรายงาน เพื่อป้องกันโมเดล Local หลอน
  3. **Provider-Agnostic & Repo-Neutral:** ไม่ผูกติดกับ Ollama และไม่ผูกติดกับโครงสร้างโปรเจกต์ใดโปรเจกต์หนึ่ง รองรับทั้ง Local LLM (Ollama, LM Studio, llama.cpp, vLLM เช่น `qwen3-coder:30b`, `mimo-v2.6:9b`, `gemma4:e2b-it-qat`) และ Cloud API (OpenRouter, OpenAI, Anthropic, Gemini)
  4. **Dual Interface (CLI + Async MCP):** แกนกลาง (Core Engine) ชุดเดียว ใช้งานได้ทั้งผ่าน CLI (`crux`) และผ่าน MCP Server (`crux mcp`) เพื่อให้ AI ตัวหลักอย่าง `agy` หรือ `claude` CLI เรียกใช้งานแบบไม่ติด Timeout และพิสูจน์ความประหยัดได้จริงผ่าน **`crux stats`**

## 2. กฎเหล็กและข้อห้าม (Non-Negotiable Rules)

AI CLI ต้องยึดกฎต่อไปนี้ในทุก Commit:

1. **Zero-Leak Reporting & Multi-Project Isolation:** รายงานช่องโหว่ (`.md`) ต้องถูกเขียนไว้นอก Git repository เสมอ และต้องแยกโฟลเดอร์ตาม `<project-slug>-<hash8>/<actor>/` เพื่อป้องกันชื่อโปรเจกต์ชนกัน, กันเผลอ `git add .` หลุดขึ้น GitHub และกันข้อมูลรั่วข้ามโปรเจกต์บน Shared Server
2. **Cross-Platform Safety (Windows-First):**
   * สิทธิ์ไฟล์ `0700`/`0600` ต้องครอบด้วย `#[cfg(unix)]` เพื่อไม่ให้คอมไพล์พังบน Windows
   * ห้ามใช้ Symlink สำหรับ `latest.md` ให้เขียนไฟล์ทับ `latest.md` ตรง ๆ เพื่อไม่ให้ติดสิทธิ์ Admin บน Windows
   * ล้าง Prefix `\\?\` จาก `std::fs::canonicalize()` และแปลง `\` เป็น `/` ก่อนคำนวณ `<hash8>` เสมอ
3. **Strict File Permissions & TTL:** บน Unix บังคับสิทธิ์โฟลเดอร์เป็น `0700` และไฟล์รายงานเป็น `0600` ทันทีที่สร้าง พร้อมกวาดลบรายงานเก่าอัตโนมัติตาม `retention_days` (และรองรับโหมด `--ephemeral` สำหรับ Server กลาง)
4. **No Raw Secrets in Config:** ห้ามเก็บ API Key ดิบในไฟล์ `.toml` เด็ดขาด ต้องอ้างอิงผ่านชื่อ Environment Variable (`api_key_env`) เท่านั้น
5. **Silent `stdout` in MCP Mode:** เมื่อรัน `crux mcp` ห้ามพิมพ์ Banner, Log หรือมาสคอตออกทาง `stdout` เด็ดขาด (เพราะ MCP ใช้ `stdout` สื่อสาร JSON-RPC) ให้ส่ง Log ทั้งหมดออก `stderr` หรือไฟล์ Log แทน
6. **Zero-Retention Server Logs:** ในโหมด `crux serve` ห้ามบันทึกซอร์สโค้ดดิบหรือข้อมูลความลับลง Log ค้างไว้
7. **Trait-First Extensibility:** ต้องแยก Trait กลางไว้ตั้งแต่ Phase 1 เพื่อขยายต่อได้โดยไม่ต้องรื้อโค้ด:
   * `LlmProvider` (รองรับ OpenAI-compatible, Anthropic, Gemini และต้องคืน `TokenUsage` กลับมาทุกครั้ง)
   * `ResourceGuard` (Phase 1 เช็ก `running < max_concurrency`, Phase 4 เติม Real-time Pre-Flight RAM/VRAM Check)
   * `Reporter` (Phase 1 ออก `.md` จาก JSON กลาง, Phase 4 เติม `--format html` แบบ 0 Token)
8. **Pragmatic Rust:** เน้นโค้ดที่อ่านง่าย ทำงานได้จริง และผ่าน `cargo test` ก่อน อนุญาตให้ใช้ `.clone()` ในจุดที่ไม่ใช่คอขวดเพื่อไม่ให้ติดหล่ม Borrow Checker เกินจำเป็น

## 3. โครงสร้างโปรเจกต์และ Crates ที่แนะนำ

### โครงสร้างโฟลเดอร์ (`crux/`)

```text
crux/
├── Cargo.toml
├── assets/
│   ├── logo-dark.png             # มาสคอตต้นฉบับ (สำหรับ Sixel/PNG terminal)
│   └── mascot.braille.txt        # ลายเส้น Braille Unicode ฝังใน Binary (ใช้ได้ทุก SSH)
└── src/
    ├── main.rs                   # Entrypoint แยกโหมด CLI / Serve / MCP
    ├── cli/                      # clap commands, queue ticket, stats table & Neofetch UI
    ├── config/                   # 2-Layer TOML loader (~/.crux/config.toml + .crux.toml)
    ├── hardware/                 # GPU/RAM scanner (sysinfo + nvidia-smi) + ResourceGuard trait
    ├── identity/                 # 0-Token actor/lane resolver + project_id hasher
    ├── core/
    │   ├── distiller.rs          # State distiller, redactor & drift detector
    │   ├── graph.rs              # tree-sitter dependency traversal (Hop 0–2)
    │   ├── verifier.rs           # 0-Token Receipt Verifier (ตรวจ file/line/snippet จริง)
    │   └── orchestrator.rs       # Micro-tasking pipeline & invariant memory
    ├── scanners/                 # Static scanner wrappers (Semgrep, Gitleaks, OSV/lockfile CVE)
    ├── providers/                # LlmProvider trait (OpenAI-compat, Gemini, Anthropic) + TokenUsage
    ├── queue/                    # SQLite strict FIFO queue, checkpoints & Token Ledger
    ├── reporters/                # JSON intermediate model + Reporter trait (.md / .html)
    ├── server/                   # HTTP Daemon API + auth + rate limit
    └── mcp/                      # Async MCP server (stdio) + 3-Layer Guardrails
```

### Crates มาตรฐานที่แนะนำใน `Cargo.toml`

* **Phase 1 MVP (เบาและคอมไพล์ไวบน Windows):** `anyhow`, `clap` (derive), `dirs`, `regex`, `reqwest` (`json`, `rustls-tls`), `serde` (`derive`), `serde_json`, `sha2`, `sysinfo`, `tokio` (`macros`, `rt-multi-thread`, `fs`, `process`), `toml`, `walkdir`
* **Phase 2–3 เพิ่มเติม:** `rusqlite` (`bundled`), `tree-sitter` + grammar crates (เริ่มจาก TypeScript/JS), `ignore`, `axum`, `owo-colors`, `tracing`, `tracing-subscriber` (ชี้ไป `stderr`)

## 4. ข้อกำหนดด้าน Config, Isolation, Verification และ Token Ledger

### 4.1 Config 2 ชั้น

1. **Machine Config (`~/.crux/config.toml` — ห้าม commit):**
   * `[hardware]`: `max_concurrency` (`"auto"` หรือเลขจำนวนเต็ม), `vram_headroom_mb` (default `768`), `ram_headroom_percent` (default `20`)
   * `[queue]`: `db_path`, `reports_dir` (default `~/.crux/reports`), `retention_days` (default `7`), `max_chunks_per_job` (default `15`), `job_timeout_sec` (default `900`), `show_actor_names` (default `true`)
   * `[budget]`: `default_context_tokens` (default `6144`), `max_output_tokens` (default `1536`)
   * `[mcp]`: `confirm_on_cloud_provider` (default `true`), `confirm_chunks_threshold` (default `8`), `stale_state_days` (default `7`)
   * `[providers.<name>]`: `type` (`openai-compatible` | `anthropic` | `gemini`), `base_url`, `model`, `api_key_env`
   * `[routing]`: `summarize`, `scan`, `deep_audit` (รองรับการจัดบทบาท Worker / Lead)
2. **Project Config (`.crux.toml` ในโปรเจกต์ — Optional, แชร์ทีมได้):**
   * `[project]`: `name`, `state_files`, `state_budget_tokens` (default `1200`), `reports_dir` (optional — ระบบจะตรวจว่าต้องอยู่นอก Git repo หรืออยู่ใน `.gitignore` เท่านั้น)
   * `[identity]`: `lane_file` (default `".lane"`), `rule_regex` (เช่น `lane\s+([a-zA-Z0-9_-]+)`)
   * `[graph]`: `max_hops` (default `2`), `ignore`
   * `[scanners]`: `enabled` (เช่น `["semgrep", "gitleaks", "osv"]`), `redact_patterns`, `cve_offline_only` (default `false` — ปิด OSV.dev lockfile fallback เมื่อทำงานแบบออฟไลน์)

### 4.2 ลำดับการระบุตัวตน (0-Token Identity Resolver)

เรียงตามลำดับความสำคัญ (หยุดทันทีที่เจอ):
1. Flag `--actor <name>` หรือ MCP header
2. ไฟล์ `.lane` ในโฟลเดอร์โปรเจกต์
3. จับ Regex จากไฟล์กฎใน `[project].state_files` ตาม `rule_regex`
4. `git config user.name`
5. OS username (`whoami`)

### 4.3 Multi-Project Isolation (`<project-slug>-<hash8>`)

เมื่อรันบนเครื่องหรือ Server ที่มีมากกว่า 1 โปรเจกต์:
* **คำนวณ `project_id`:** ใช้ `<folder-slug>-<sha256(normalized_canonical_path)[0..8]>` (เช่น `baicert-a1b2c3d4`)
* **โครงสร้างที่เก็บรายงาน:**
  ```text
  ~/.crux/reports/                  (0700 on Unix)
  └── <project-slug>-<hash8>/       (0700 on Unix)
      └── <actor>/                  (0700 on Unix)
          ├── 20261219-001500-a8f31c.md   (0600 on Unix)
          ├── 20261219-001500-a8f31c.json (0600 on Unix)
          └── latest.md             (เขียนไฟล์ทับตรง ๆ ไม่ใช้ Symlink)
  ```
* **Project Scoping:** คำสั่ง `crux report latest`, `crux queue`, และ `crux stats` จะกรองตาม `project_id` ของ `cwd` ปัจจุบันเป็นค่าเริ่มต้น (ใส่ `--all` เพื่อดูทั้งหมด) ส่วน MCP `get_report` บังคับเช็กว่า `job_id` ต้องตรงกับ `project_id` และ `actor` เดียวกันเท่านั้น

### 4.4 ด่านดัก MCP 3 ชั้น (MCP Guardrails) & Use Cases ดัก User Error

1. **Auto Root Lock:** ยึดโฟลเดอร์เปิดงาน (`roots` / `--root` / `cwd`) เป็นขอบเขตหลัก งานปกติในโปรเจกต์รันทันที หากส่ง path หลุดออกนอกขอบเขตให้ **บล็อกทันที**
2. **Conditional Confirmation Gate:** คืนสถานะ `CONFIRMATION_REQUIRED` พร้อมผล `--dry-run` (0 Token) และ `dry_run_token` เฉพาะเมื่อเจอเคสเสี่ยง
3. **Actionable Guidance:** แนบทางเลือกแก้ที่ชัดเจนเพื่อให้ AI ถามผู้ใช้จบใน 1 ประโยค

| # | Use Case (ความผิดพลาดที่พบบ่อย) | สัญญาณที่ระบบตรวจพบ | พฤติกรรมของ CRUX |
| :--- | :--- | :--- | :--- |
| **UE-01** | เปิด CLI/MCP ผิดโฟลเดอร์ (เช่น อยู่ระดับ `/opt/projects`) | ไม่มี `.git` หรือมีหลาย repo ย่อยซ้อนข้างใน | **เบรก + ถามยืนยัน** พร้อมลิสต์โฟลเดอร์ Git ย่อยให้เลือก |
| **UE-02** | AI ส่ง path ข้ามไปอ่านโปรเจกต์อื่นบน Shared Server | Path ออกนอก `root` หรือ `project_id` ไม่ตรงกัน | **บล็อกทันที (`ACCESS_DENIED`)** |
| **UE-03** | เผลอสั่งสแกนทั้ง repo 200+ ไฟล์จนแช่คิวทีม | Chunks เกิน `confirm_chunks_threshold` | **เบรก + โชว์ `--dry-run`** แนะนำให้ใช้ `--diff` หรือระบุฟีเจอร์ |
| **UE-04** | เผลอผลาญ Cloud Token เสียเงินโดยนึกว่ารัน Local ฟรี | Routing ชี้ไป Provider ที่มี `api_key_env` | **เตือนก่อนรัน** ระบุชื่อโมเดลและประมาณการ Token |
| **UE-05** | ลืมอัปเดต `work-state` จนล้าหลังกว่าโค้ดจริง (State Drift) | ไฟล์ state เก่ากว่า `git log` เกิน `stale_state_days` | **เสนอทางเลือก** ถามว่าจะพ่วง `git diff` ล่าสุดไหม |
| **UE-06** | เผลอตั้ง `reports_dir` เข้ามาใน Git repo โดยไม่ ignore | ปลายทางอยู่ใน Git working tree ที่ไม่ถูก ignore | **ปฏิเสธการเขียน** กันเผลอ push ผังช่องโหว่ขึ้น Git |
| **UE-07** | กดสั่งสแกนซ้ำรัว ๆ หรือส่งงานชนกับเพื่อนร่วมทีม | เจอคิวซ้ำของคนเดิม หรือ Worker ติดคิวคนอื่น | **Dedupe** คืน `job_id` เดิม หรือออก **บัตรคิว FIFO + ETA** |

### 4.5 0-Token Receipt Verifier (ตรวจหลักฐานกัน AI หลอน)

เพื่อแก้ปัญหาโมเดล Local อ้างเลขบรรทัดหรือชื่อฟังก์ชันมั่วก่อนส่งรายงานต่อให้ Lead AI:
* ทุก `finding` และ `test_case` ใน JSON กลางต้องแนบ `evidence` (`file`, `line_start`, `line_end`, `snippet`, `rule_id` ถ้ามี)
* ก่อนเรนเดอร์ไฟล์ `.md` ให้ Rust รัน `verify_receipts()` (0 Token) เปิดตรวจไฟล์จริงบนดิสก์ว่า `file` มีอยู่จริงและ `snippet` ตรงกับช่วงบรรทัดที่อ้างหรือไม่
* หากตรวจผ่านให้ตั้ง `verified: true` หากไม่ตรงให้ตีตรา **`[UNVERIFIED]`** (หรือกรองทิ้งตาม Config) เพื่อให้รายงานที่ส่งผ่าน MCP แม่นยำและไม่เปลือง Cloud Token ของ Lead AI

### 4.6 Token Ledger & `crux stats` (มิเตอร์วัดความประหยัดและจัดอันดับ)

เก็บตัวเลขจริงจาก `usage` ของ LLM API (`prompt_tokens`, `completion_tokens`) เทียบกับขนาดบริบทดิบก่อนย่อ:
* **ฟิลด์ที่เก็บต่อ 1 Job:** `raw_context_tokens` (ขนาดก่อน Distill/Skeleton), `prompt_tokens`, `completion_tokens`, `distill_saved_tokens` (`raw - prompt`), `provider_mode` (`local` | `cloud`), `estimated_cloud_tokens_saved`
* **คำสั่ง CLI:**
  * `crux stats` / `crux stats --me [--days 7|30|all]` — สรุปยอด Token ของตัวเอง
  * `crux stats --leaderboard [--all]` — จัดอันดับสายประหยัดในโปรเจกต์ปัจจุบัน (เคารพ `show_actor_names = false` โดยแสดงเป็นนามแฝงแทนชื่อจริง)

### 4.7 โครงสร้างผลลัพธ์กลาง (JSON Intermediate Report)

* `job_id`, `project_id`, `actor`, `project_name`, `target_scope`, `created_at`, `duration_ms`
* `token_stats`: `raw_context_tokens`, `prompt_tokens`, `completion_tokens`, `distill_saved_tokens`, `provider_mode`, `estimated_cloud_tokens_saved`
* `findings[]`: `id`, `severity` (`P0`|`P1`|`P2`|`P3`), `source` (`static`|`ai`), `category` (`security`|`bug`|`perf`|`pdpa`), `title`, `description`, `fix_suggestion`, `evidence` (`file`, `line_start`, `line_end`, `snippet`, `rule_id`, `verified`)
* `test_cases[]`: `title`, `target_file`, `scenario_type` (`edge`|`negative`|`auth`|`concurrency`), `steps`, `expected_result`, `code_snippet`, `evidence` (`file`, `line_start`, `line_end`, `snippet`, `verified`)

## 5. แผนการพัฒนาทีละขั้นตอน (Step-by-Step Implementation Plan)

> **วิธีทำงานของ AI CLI:** ทำทีละ Step ตามลำดับ จบแต่ละ Step ให้รันคำสั่งตรวจสอบ (`Verify`) ให้ผ่าน 100% แล้วค่อยเริ่ม Step ถัดไป

### Phase 1 — Core Engine & Standalone MVP (รันได้จริงบนโน้ตบุ๊ก Windows)

* **Step 1.1: Bootstrap Rust Crate & CLI Skeleton**
  * สร้างโปรเจกต์ Rust ด้วย `cargo new crux` และตั้งค่า `Cargo.toml` ชุด MVP
  * วางคำสั่ง `clap` ครบชุด: `init`, `doctor`, `scan`, `status`, `queue`, `cancel`, `report`, `stats`, `serve`, `mcp`
  * *Verify:* `cargo check` ผ่าน 0 error และรัน `cargo run -- --help` แสดงรายการคำสั่งครบ

* **Step 1.2: Hardware Scanner (`crux init`), 2-Layer Config & Identity Resolver**
  * สร้าง `hardware/` อ่าน RAM (`sysinfo`) และ GPU VRAM (`nvidia-smi` CLI) หัก Safety Headroom คำนวณ `max_concurrency`
  * สร้าง `config/` โหลด `~/.crux/config.toml` + `.crux.toml` พร้อม `ResourceGuard` Trait เวอร์ชันแรก
  * สร้าง `identity/` ตามลำดับ 5 ขั้น และฟังก์ชันสร้าง `project_id` (`<slug>-<hash8>` ที่ล้าง `\\?\` บน Windows แล้ว)
  * *Verify:* รัน `crux init` สร้างไฟล์ `~/.crux/config.toml` สำเร็จ และมี Unit Test ทดสอบสูตร concurrency + `project_id`

* **Step 1.3: State Distiller / Redactor & `--dry-run`**
  * สร้าง `core/distiller.rs`: ย่อ `state_files` ให้อยู่ใน `state_budget_tokens`, เซ็นเซอร์ IP/Path/fileId/Secrets และตรวจ State Drift เทียบ `git log`
  * สร้างตัวดึงไฟล์เป้าหมาย (`--diff` หรือ path) และคำนวณ `raw_context_tokens` เทียบกับ Token หลังย่อ เพื่อแสดงผลใน `crux scan --dry-run` (0 Token)
  * *Verify:* Unit Test ทดสอบกับ `PROJECT-STATE.md` จำลองต้องไม่มีความลับหลุด และ `--dry-run` แสดงงบ Token อยู่ในกรอบ 4K–8K

* **Step 1.4: `LlmProvider` Trait (OpenAI-Compatible), JSON Report (with `evidence` & `TokenUsage`) & Isolated `.md` Reporter**
  * สร้าง `providers/` พร้อม `LlmProvider` Trait ที่คืนทั้งเนื้อหาและ `TokenUsage` (`prompt_tokens`, `completion_tokens`)
  * สร้าง `reporters/` เก็บผล JSON กลาง (มีฟิลด์ `evidence` และ `token_stats`) และ `MarkdownReporter` เขียนไฟล์ `.md` ลง `~/.crux/reports/<slug>-<hash8>/<actor>/` พร้อมเขียนทับ `latest.md` และเช็กไม่ให้เขียนลง Git working tree (UE-06)
  * แสดงผลสรุปพร้อมมาสคอต Crux แบบ Neofetch (`assets/mascot.braille.txt` + `--quiet`)
  * *Verify:* รัน `crux scan <file>` ยิงเข้า Ollama Local จริง (เช่น `qwen3-coder:30b` หรือ `mimo-v2.6:9b`) ได้ไฟล์ `.md` นอก repo และแสดงยอด Token ที่ประหยัดได้

### Phase 2 — `tree-sitter`, Static Scanner, Receipt Verifier, FIFO Queue & `crux stats`

* **Step 2.1: `tree-sitter` Dependency Graph (Hop 0–2)**
  * อัปเกรด `core/graph.rs` ด้วย `tree-sitter` (เริ่มจาก TypeScript/JS) สกัด Skeleton สำหรับ Hop 1–2 เพื่อคุมบริบท 4K–8K

* **Step 2.2: SQLite Strict FIFO Queue, Checkpoint & Token Ledger (`crux stats`)**
  * สร้าง `queue/` ใช้ SQLite เก็บตาราง `jobs` (รวมคอลัมน์ `raw_context_tokens`, `prompt_tokens`, `completion_tokens`, `distill_saved_tokens`, `provider_mode`, `estimated_cloud_tokens_saved`) และตาราง `checkpoints`
  * บังคับ Strict FIFO + Dedupe (UE-07) + Fairness Guard + TTL Cleanup (`retention_days`)
  * ทำคำสั่ง `crux status`, `crux queue`, `crux cancel` และ **`crux stats` (`--me`, `--leaderboard`, `--days`, `--all`)**
  * *Verify:* ทดสอบส่ง 2 งานชนกันได้บัตรคิว FIFO, รีสตาร์ตกลางทางทำต่อจาก Checkpoint ได้ และ `crux stats --leaderboard` แสดงสถิติแยกตาม `project_id` ถูกต้อง

* **Step 2.3: Static Scanners Wrapper (0 Token), `crux doctor` & 0-Token Receipt Verifier**
  * สร้าง `scanners/` เรียก `semgrep`, `gitleaks`, และ `osv` (`osv-scanner` CLI พร้อม fallback อ่าน `Cargo.lock`/`package-lock.json`/`requirements.txt`/`go.mod` ยิง OSV.dev API แบบ 0-Token) + คำสั่ง `crux doctor`
  * สร้าง `core/verifier.rs` (`verify_receipts()`) ตรวจ `evidence` (`file`, `line_start`, `line_end`, `snippet`) กับไฟล์จริงบนดิสก์ก่อนเขียน `.md` ตีตรา `[UNVERIFIED]` หาก AI หลอน
  * อัปเกรด `core/orchestrator.rs` แยกส่งงานเป็น Micro-Tasks ตาม `--focus` (`security`, `test`, `perf`)
  * *Verify:* Unit Test ยืนยันว่า Finding ที่อ้างเลขบรรทัด/โค้ดมั่วถูกตีตรา `[UNVERIFIED]` อัตโนมัติ

### Phase 3 — Async MCP Server with Guardrails, Team Mode & Multi-Provider

* **Step 3.1: Async MCP Server (`crux mcp`) & 3-Layer Guardrails**
  * สร้าง `mcp/` บน `stdio` JSON-RPC 2.0 (ปิดมาสคอตและส่ง Log ไป `stderr`)
  * ติดตั้งด่านดัก 3 ชั้นครอบคลุม `UE-01` ถึง `UE-07` และเปิด 4 Tools: `get_project_brief`, `start_scan`, `get_scan_status`, `get_report`

* **Step 3.2: Team Daemon (`crux serve`) & Remote CLI Mode**
  * สร้าง `server/` ด้วย `axum` รับ `ScanPayload` จากเครื่องลูกผ่าน HTTP JSON พร้อม Bearer Token Auth, Rate Limit, Zero-Retention Logging และโหมด `--ephemeral`
  * อัปเกรด CLI ให้ตรวจ `server_url` เพื่อสลับเป็น Remote Client อัตโนมัติ

* **Step 3.3: Cloud Adapters & Smart Model Routing**
  * เพิ่ม `AnthropicProvider` และ `GeminiProvider` ใต้ `LlmProvider` Trait และเชื่อม `[routing]`

### Phase 4 — Dynamic Pre-Flight Guard, HTML Export & Open-Source Release

* **Step 4.1: Dynamic Pre-Flight `ResourceGuard` & Multi-Worker**
  * ตรวจ RAM/VRAM จริงก่อนดึงคิวถัดไป + รองรับ Multi-Worker (2–5 คิว) บนเครื่องสเปกสูง

* **Step 4.2: `HtmlReporter` (0 Token)**
  * เพิ่ม `--format html` ใน `reporters/` เรนเดอร์จาก JSON กลางเป็นไฟล์ `.html` ออฟไลน์

* **Step 4.3: Open-Source Release Packaging**
  * เขียน `README.md` (มี Tagline, `How it works`, Quickstart, Benchmark จาก `crux stats`), ไฟล์ **`SECURITY.md`** (อธิบาย Zero-Retention, Redactor, Multi-Project Isolation), และ GitHub Actions Build Binary ข้าม OS (Windows / Linux / macOS) พร้อม CI badge

## 6. แนวทางปฏิบัติสำหรับ AI CLI ระหว่างทำงาน (Working Protocol)

1. **ทำงานทีละ Step เท่านั้น:** ห้ามข้ามไปเขียนโค้ด Phase ถัดไปขณะที่ Step ปัจจุบันยังคอมไพล์ไม่ผ่าน
2. **ตรวจ Compile & Test เสมอ:** หลังแก้โค้ดทุกครั้งให้รัน `cargo check` และ `cargo test`
3. **Atomic Commits:** จบแต่ละ Step ให้สรุปสิ่งที่ทำและผลทดสอบ (ห้าม commit `~/.crux/config.toml`, ไฟล์รายงาน `.md`, หรือ `.env`)
4. **ถามเมื่อไม่ชัวร์เรื่อง Domain:** หากมีทางเลือกด้าน UX หรือโครงสร้างข้อมูลที่ไม่ได้ระบุไว้ในเอกสารนี้ ให้เสนอตัวเลือกสั้น ๆ พร้อมข้อดี-ข้อเสียให้เจ้าของโปรเจกต์ตัดสินใจก่อนลงมือ