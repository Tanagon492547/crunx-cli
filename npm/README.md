# @tanagon2547/crunx-cli (CRUX)

**Self-hosted Local AI Gateway & State-Driven DevSecOps CLI in Rust** — no Git or Rust toolchain required.

This npm package automatically downloads the matching prebuilt native binary from [GitHub Releases](https://github.com/Tanagon492547/crunx-cli/releases) and verifies its SHA-256 checksum during `postinstall`.

## Install

```bash
npm install -g @tanagon2547/crunx-cli
```

## Quick Start

```bash
# Standalone (1 PC)
crux init
crux scan --diff

# Host Server
crux init
crux serve --host 0.0.0.0 --ephemeral

# Switch model / connect Cloud or custom AI gateway securely (hidden key vault)
crux model list
crux model set qwen3:4b
crux model connect openrouter --model qwen/qwen3-32b --role all

# Fast 0-token sweep or attach custom spec/plan docs
crux scan --static-only
crux scan --diff --spec docs/plan.md

# Client PC (web-style session login)
crux login http://<HOST_IP>:4815
crux scan --diff -d         # Background scan (returns immediately)
crux ps -a                  # View entire team FIFO queue (alias: queue -a)
crux logs -f                # Follow latest job (Ctrl+C detaches without cancelling)
crux stop <JOB_ID>          # Cancel job immediately (alias: cancel)
crux report latest          # Auto-fetch completed remote report & verify locally
crux feedback SEC-001 --verdict fp --reason "Explain why"
crux feedback --list        # Inspect saved feedback memory
crux feedback --delete 1    # Delete an entry by ID
crux feedback --merge DIR   # Merge & triage multiple exported bundles
crux stats --models --all   # Compare Local vs Cloud model precision & latency
crux hook install           # Non-destructive Git pre-push hook

# Upgraded GPU/RAM?
crux init --rescan-hardware
```

## Real-World Model & Resource Benchmarks (Anonymized)

**Test Machine Baseline (Local Runs):** 16-core CPU, 32 GB System RAM, NVIDIA RTX 3050 Ti Laptop GPU (4 GB VRAM), Windows 11, Ollama.  
**Total Audited Benchmark Time:** **~4h 00m** (`14,381s` across 14 audited job runs).

| Model (Mode) | Size / Quant | Resource Usage (32 GB RAM / 4 GB VRAM Test Host) | Total Elapsed Time (Until Done) | Feedback Precision |
| :--- | :--- | :--- | :--- | :---: |
| `qwen/qwen4-35b-a3b` *(Cloud API)* | Remote FP8/BF16 | 0 GB local RAM / VRAM | `22m 51s` total (`8` runs; avg `2m 51s` · `45s` `--diff`) | **`87.4%`** (90/103; `100%` on Next.js/Firebase) |
| `qwen4:35b-a3b` *(Local, 56.4B)* | `36 GB` (`Q4_K_M`) | Exceeds 32 GB RAM → SSD swap (needs ≥ 64 GB RAM) | `2h 01m 57s` total (`7,316.5s`, 20 chunks) | **`100.0%`** (11/11; 0 FP, 2 `CRUX-SKIP`) |
| `qwen3.8:27b` *(Local, 27.3B Dense)* | `16.5 GiB` (`Q4_K_M`) | Fits 32 GB RAM (`91% CPU / 9% GPU`, no swap) | `4h 34m` partial (`11/20` chunks cancelled) | **`100.0%`** (5/5; ~4 skips) — use MoE instead |
| `qwen2.5-coder:7b` *(Local, 7.6B)* | `4.7 GB` (`Q4_K_M`) | Spills 4 GB VRAM → RAM offload | `1h 34m 54s` total (`4` runs; avg `23m 43s`) | `3.8%` (1/26) |
| `qwen3:4b` *(Local, 4.0B)* | `2.5 GB` (`Q4_K_M`) | Fits 4 GB VRAM (`4.2 GB` runtime) | `~1–3m` (`--diff` baseline) | Baseline only |
| `--static-only` *(0-Token)* | N/A | 0 GB VRAM | `0.2–3s` (`211 ms` Gitleaks) | Deterministic |

### Standardized `CRUX-Bench v1` Leaderboard (CRUX `v0.3.0`)

| Model | Score | Recall | P0 | Precision | Traps | CVE | Zero-Leak | Elapsed |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `qwen4:35b-a3b` *(Local 36 GB MoE)* | **`100.0`** | 100% | 3/3 | 100% | 4/4 | 4/4 | PASS | `297.08s` |
| `qwen/qwen4-35b-a3b` *(Cloud)* | **`94.6`** | 100% | 3/3 | 89% | 3/4 | 4/4 | PASS | `20.55s` |
| `mimo-v2.6:9b-q4_K_M` *(Local 6.6 GB)* | **`94.4`** | 88% | 3/3 | 100% | 4/4 | 4/4 | PASS | `503.34s` |
| `qwen3-coder:30b` *(Local 19 GB MoE)* | **`85.0`** | 75% | 2/3 | 75% | 4/4 | 4/4 | PASS | `249.94s` |

Tip: Set `model = "auto"` (safe `≤ 70%` RAM fit, skips `-mlx` on Windows/Linux) and `think = "low"` (auto-falls back cleanly across bool-only and non-thinking models, with NDJSON streaming thinking-loop guard). On 16–32 GB RAM, **`mimo-v2.6:9b-q4_K_M`** (`6.6 GB`, `94.4/100`) is the best compact accuracy sweet spot and **`qwen3-coder:30b`** (`19 GB` MoE, `85.0/100`) is the fastest no-swap local model.  
Benchmark your own model in 2–6 minutes with **[crunx-bench](https://github.com/Tanagon492547/crunx-bench)** (6 languages, 4 CVE ecosystems, 4 FP traps, fake `.env` zero-leak gate).

Run `crux help` or `crux doctor` anytime. Full documentation & security policy:
https://github.com/Tanagon492547/crunx-cli
