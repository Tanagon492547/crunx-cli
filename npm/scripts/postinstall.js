"use strict";

const crypto = require("crypto");
const { execFileSync } = require("child_process");
const fs = require("fs");
const https = require("https");
const os = require("os");
const path = require("path");

if (process.env.CRUX_SKIP_DOWNLOAD === "1") {
  console.log("[crux] CRUX_SKIP_DOWNLOAD=1 — skipping binary download.");
  process.exit(0);
}

const REPO = "Tanagon492547/crunx-cli";
const pkg = require(path.join(__dirname, "..", "package.json"));
const tag = `v${pkg.version}`;

function detectTarget() {
  const key = `${process.platform}:${process.arch}`;
  const map = {
    "win32:x64": { target: "x86_64-pc-windows-msvc", ext: "zip", bin: "crux.exe" },
    "linux:x64": { target: "x86_64-unknown-linux-gnu", ext: "tar.gz", bin: "crux" },
    "darwin:arm64": { target: "aarch64-apple-darwin", ext: "tar.gz", bin: "crux" },
    "darwin:x64": { target: "x86_64-apple-darwin", ext: "tar.gz", bin: "crux" },
  };
  const info = map[key];
  if (!info) {
    throw new Error(`Unsupported platform/architecture: ${key}`);
  }
  return info;
}

function downloadFile(url, destPath, redirects = 0) {
  return new Promise((resolve, reject) => {
    if (redirects > 5) {
      return reject(new Error("Too many HTTP redirects while downloading CRUX binary."));
    }
    const req = https.get(
      url,
      { headers: { "User-Agent": "crunx-cli-npm-installer" } },
      (res) => {
        if (
          res.statusCode >= 300 &&
          res.statusCode < 400 &&
          res.headers.location
        ) {
          res.resume();
          return resolve(downloadFile(res.headers.location, destPath, redirects + 1));
        }
        if (res.statusCode !== 200) {
          res.resume();
          return reject(new Error(`Download failed (HTTP ${res.statusCode}): ${url}`));
        }
        const out = fs.createWriteStream(destPath);
        res.pipe(out);
        out.on("finish", () => out.close(resolve));
        out.on("error", reject);
      }
    );
    req.on("error", reject);
  });
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex").toLowerCase();
}

async function main() {
  const { target, ext, bin } = detectTarget();
  const archive = `crux-${tag}-${target}.${ext}`;
  const baseUrl = `https://github.com/${REPO}/releases/download/${tag}`;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "crux-npm-"));

  try {
    const archivePath = path.join(tmpDir, archive);
    const sumsPath = path.join(tmpDir, "SHA256SUMS.txt");

    console.log(`[crux] Downloading ${archive}...`);
    await downloadFile(`${baseUrl}/${archive}`, archivePath);
    await downloadFile(`${baseUrl}/SHA256SUMS.txt`, sumsPath);

    const sumsLines = fs.readFileSync(sumsPath, "utf8").split(/\r?\n/);
    const match = sumsLines.find((line) => line.includes(archive));
    if (!match) {
      throw new Error(`Checksum entry for ${archive} not found in SHA256SUMS.txt.`);
    }
    const expected = match.trim().split(/\s+/)[0].toLowerCase();
    const actual = sha256File(archivePath);
    if (actual !== expected) {
      throw new Error(`SHA-256 mismatch! Expected ${expected}, got ${actual}.`);
    }

    const extractDir = path.join(tmpDir, "unpacked");
    fs.mkdirSync(extractDir, { recursive: true });
    if (ext === "zip") {
      execFileSync(
        "powershell",
        [
          "-NoProfile",
          "-Command",
          `Expand-Archive -Path '${archivePath.replace(/'/g, "''")}' -DestinationPath '${extractDir.replace(/'/g, "''")}' -Force`,
        ],
        { stdio: "inherit" }
      );
    } else {
      execFileSync("tar", ["-xzf", archivePath, "-C", extractDir], { stdio: "inherit" });
    }

    const nativeDir = path.join(__dirname, "..", "bin", "native");
    fs.mkdirSync(nativeDir, { recursive: true });
    const destBin = path.join(nativeDir, bin);
    fs.copyFileSync(path.join(extractDir, bin), destBin);
    if (process.platform !== "win32") {
      fs.chmodSync(destBin, 0o755);
    }

    console.log(`[crux] Installed ${tag} binary successfully! Run \`crux help\` to get started.`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(`[crux] postinstall error: ${err.message}`);
  console.error(
    "[crux] Fallback: install directly with install.ps1 / install.sh from https://github.com/Tanagon492547/crunx-cli"
  );
  process.exit(1);
});
