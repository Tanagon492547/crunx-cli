#!/usr/bin/env node
"use strict";

const { spawnSync } = require("child_process");
const fs = require("fs");
const path = require("path");

const binName = process.platform === "win32" ? "crux.exe" : "crux";
const binPath = path.join(__dirname, "native", binName);

if (!fs.existsSync(binPath)) {
  console.error(
    "[crux] Native binary not found at " +
      binPath +
      ". Try `npm rebuild @tanagon2547/crunx-cli` or install via install.ps1 / install.sh from https://github.com/Tanagon492547/crunx-cli."
  );
  process.exit(1);
}

const result = spawnSync(binPath, process.argv.slice(2), { stdio: "inherit" });
if (result.error) {
  console.error("[crux] Failed to launch binary:", result.error.message);
  process.exit(1);
}
process.exit(result.status === null ? 1 : result.status);
