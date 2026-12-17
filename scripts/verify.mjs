import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const rootDir = process.cwd();
const nodeBinDir = path.dirname(process.execPath);
const envPath = `${nodeBinDir}${path.delimiter}${process.env.PATH ?? ""}`;
const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";

function resolveScannerPython() {
  const winVenv = path.join(rootDir, "services/scanner/.venv/Scripts/python.exe");
  if (fs.existsSync(winVenv)) return winVenv;

  const unixVenv = path.join(rootDir, "services/scanner/.venv/bin/python");
  if (fs.existsSync(unixVenv)) return unixVenv;

  return "python";
}

function runStep(label, command, args, cwd = rootDir) {
  console.log(`\n[verify] ${label}...`);
  const result = spawnSync(command, args, {
    cwd,
    stdio: "inherit",
    shell: process.platform === "win32" && command.endsWith(".cmd"),
    env: { ...process.env, PATH: envPath },
  });

  if (result.status !== 0) {
    console.error(`[verify] FAILED: ${label}`);
    process.exit(result.status ?? 1);
  }
}

const scannerPython = resolveScannerPython();
const includeFormatCheck = process.argv.includes("--with-format");

if (includeFormatCheck) {
  runStep("Root Prettier check", npmCmd, ["run", "format:check"]);
}

runStep("API lint", npmCmd, ["--prefix", "apps/api", "run", "lint"]);
runStep("API typecheck", npmCmd, ["--prefix", "apps/api", "run", "typecheck"]);
runStep("API build", npmCmd, ["--prefix", "apps/api", "run", "build"]);
runStep("API tests", npmCmd, ["--prefix", "apps/api", "test"]);

runStep("Web lint", npmCmd, ["--prefix", "apps/web", "run", "lint"]);
runStep("Web typecheck", npmCmd, ["--prefix", "apps/web", "run", "typecheck"]);
runStep("Web build", npmCmd, ["--prefix", "apps/web", "run", "build"]);

const scannerDir = path.join(rootDir, "services/scanner");
runStep("Scanner ruff check", scannerPython, ["-m", "ruff", "check", "."], scannerDir);
runStep(
  "Scanner ruff format check",
  scannerPython,
  ["-m", "ruff", "format", "--check", "."],
  scannerDir,
);
runStep("Scanner pytest", scannerPython, ["-m", "pytest"], scannerDir);

console.log("\n[verify] All quality gates passed.");
