# CLAUDE.md — CRUX Project Rules & Working Guide

> กฎเฉพาะโปรเจกต์ **CRUX** (Tier 3) สำหรับทั้ง `athen-pm` และ `athen-dev`
> แหล่งความจริงหลักด้านสถาปัตยกรรมและแผนงาน: [crux_ai_cli_execution_guide.md](./crux_ai_cli_execution_guide.md)

---

## 1. ภาพรวมโปรเจกต์
- **ชื่อโปรเจกต์:** CRUX — Self-Hosted Local AI Gateway & State-Driven DevSecOps Orchestrator
- **ภาษาหลัก:** Rust (Pragmatic Rust — เน้นอ่านง่าย ผ่าน `cargo check` / `cargo test` ก่อน อนุญาต `.clone()` ในจุดที่ไม่ใช่คอขวด)
- **สเปกเป้าหมาย (Frugal-First):** รันเสถียรบนโน้ตบุ๊ก VRAM 4GB, Context 4K–8K, 1 คิวเริ่มต้น และขยายอัตโนมัติบนเครื่องสเปกสูงได้

---

## 2. กฎเหล็กของโปรเจกต์ (Non-Negotiable Rules)
1. **Zero-Leak Reporting & Multi-Project Isolation:**
   - รายงานสแกน (`.md` / `.json`) ต้องเขียนไว้นอก Git repo เสมอที่ `~/.crux/reports/<project-slug>-<hash8>/<actor>/`
   - ปฏิเสธการเขียนหาก `reports_dir` ชี้เข้า Git working tree โดยไม่ได้อยู่ใน `.gitignore` (UE-06)
2. **Strict File Permissions & TTL:**
   - โฟลเดอร์รายงานสิทธิ์ `0700` และไฟล์รายงาน `0600` (ฝั่ง Unix ใช้ `PermissionsExt`, ฝั่ง Windows จำกัดสิทธิ์ Owner-only / fallback แจ้งเตือน)
   - รองรับ TTL cleanup ตาม `retention_days` และโหมด `--ephemeral`
3. **No Raw Secrets in Config:**
   - ห้ามเก็บ API Key ดิบใน `.toml` เด็ดขาด — ใช้ `api_key_env` อ้างอิง Environment Variable เท่านั้น
4. **Silent `stdout` in MCP Mode:**
   - โหมด `crux mcp` ห้ามพิมพ์ Banner, มาสคอต หรือ Log ออก `stdout` เด็ดขาด (ส่ง Log ทั้งหมดไป `stderr`)
5. **Zero-Retention Server Logs:**
   - โหมด `crux serve` ห้ามบันทึกซอร์สโค้ดดิบหรือข้อมูลความลับค้างใน Log
6. **Trait-First Extensibility:**
   - แยก Trait หลักไว้ตั้งแต่ Phase 1: `LlmProvider`, `ResourceGuard`, `Reporter`
7. **Step-by-Step Verification:**
   - ทำทีละ Step ตามลำดับใน `crux_ai_cli_execution_guide.md` ห้ามข้าม Phase
   - จบทุก Step ต้องผ่าน `cargo check` และ `cargo test` ก่อนไปต่อ

---

## 3. Component-First & Modularity Rules
- **Extract on Reuse (≥ 2 จุด):** Logic/Helper/Model ที่ใช้ร่วมกันตั้งแต่ 2 โมดูลขึ้นไป ต้องแยกเป็น Shared Module ห้าม copy-paste
- **~200-Line Split:** ไฟล์โค้ดใดยาวเกิน ~200 บรรทัดหรือรับผิดชอบหลายหน้าที่ ให้แยกเป็นไฟล์ย่อยตาม Single Responsibility (เช่น แยก `redactor.rs` ออกจาก `distiller.rs`, แยก `fs_guard.rs` ใน `reporters/`, แยก handler ของแต่ละ subcommand ใน `cli/`)

---

## 4. Git & Local Docs Hygiene
- **Commit / Push เฉพาะเมื่อเจ้าของโปรเจกต์สั่งเท่านั้น** และห้ามเปิด GitHub Actions / CI เองโดยไม่ได้รับคำสั่ง
- **ห้าม Commit เข้า Git เด็ดขาด:**
  - `docs-state-work/*` (ไฟล์สถานะงานเก็บ Local + Sync Google Drive แยกต่างหาก)
  - `.env`, `.env.*`, `~/.crux/config.toml`, ไฟล์รายงาน `.md` / `.json` จากการสแกน

---

## 5. Dynamic Project Rules (`PROJ-*`)

| รหัสกฎ | หมวดหมู่ | รายละเอียด | สถานะ |
| :--- | :--- | :--- | :--- |
| `PROJ-001` | Toolchain (Windows) | บนเครื่อง dev นี้ `rustc`/`cargo` อยู่ที่ `%USERPROFILE%\.cargo\bin` — หาก shell ปัจจุบันไม่เจอ ให้ prepend เข้า `PATH` เฉพาะ session | `ACTIVE` |
| `PROJ-002` | *[พื้นที่เพิ่มกฎเฉพาะโปรเจกต์]* | *[สั่งในแชทเช่น "เพิ่มกฎโปรเจกต์ว่า..."]* | `PENDING` |
