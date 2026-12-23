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

# Upgraded GPU/RAM?
crux init --rescan-hardware
```

Run `crux help` or `crux doctor` anytime. Full documentation & security policy:
https://github.com/Tanagon492547/crunx-cli
