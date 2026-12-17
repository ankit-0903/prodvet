import fs from "node:fs";

const scannerPython = fs.existsSync("services/scanner/.venv/Scripts/python.exe")
  ? "services/scanner/.venv/Scripts/python.exe"
  : fs.existsSync("services/scanner/.venv/bin/python")
    ? "services/scanner/.venv/bin/python"
    : "python";

const quote = (files) => files.map((file) => `"${file}"`).join(" ");

export default {
  "apps/api/**/*.{ts,js,mjs}": (files) => [
    `node apps/api/node_modules/eslint/bin/eslint.js --config apps/api/eslint.config.mjs --fix ${quote(files)}`,
    `prettier --write ${quote(files)}`,
  ],
  "apps/web/**/*.{ts,tsx,js,mjs}": (files) => [
    `node apps/web/node_modules/eslint/bin/eslint.js --config apps/web/eslint.config.mjs --fix ${quote(files)}`,
    `prettier --write ${quote(files)}`,
  ],
  "*.{json,md,yml,yaml,mjs}": ["prettier --write"],
  ".github/**/*.{yml,yaml,md}": ["prettier --write"],
  "docs/**/*.md": ["prettier --write"],
  "services/scanner/**/*.py": (files) => [
    `${scannerPython} -m ruff check --fix ${quote(files)}`,
    `${scannerPython} -m ruff format ${quote(files)}`,
  ],
};
