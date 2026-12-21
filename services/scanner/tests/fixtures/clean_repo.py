from pathlib import Path

_CLEAN_FILES: dict[str, str] = {
    ".env.example": (
        "JWT_SECRET=<YOUR_JWT_SECRET>\n"
        "DATABASE_URL=<POSTGRES_CONNECTION_STRING>\n"
        "OPENAI_API_KEY=<YOUR_OPENAI_API_KEY>\n"
    ),
    "package.json": """{
  "name": "clean-sample-app",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "cors": "^2.8.5",
    "express": "^4.21.2",
    "helmet": "^8.0.0"
  }
}
""",
    "package-lock.json": """{
  "name": "clean-sample-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true
}
""",
    "src/server.ts": """import cors from "cors";
import express from "express";
import helmet from "helmet";

const app = express();

app.use(helmet());
app.use(
  cors({
    origin: ["https://clean.prodvet.dev"],
    credentials: true,
  }),
);

app.get("/api/session", (_req, res) => {
  res.cookie("sid", "signed-token", { httpOnly: true, secure: true });
  res.json({ ok: true, keyConfigured: Boolean(process.env.OPENAI_API_KEY) });
});
""",
    "requirements.txt": "fastapi==0.115.0\nhttpx==0.28.1\nuvicorn==0.34.0\n",
    "api.py": """import os

import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

DEBUG = os.getenv("DEBUG", "false").lower() == "true"

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://clean.prodvet.dev"],
    allow_credentials=True,
)


def fetch_status() -> int:
    response = httpx.get("https://api.github.com/zen", verify=True, timeout=5.0)
    return response.status_code
""",
}


def build_clean_repo(dest_dir: Path) -> Path:
    """Materialize a hardened Next.js/Express + Python repository fixture into dest_dir."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    for rel_path, content in _CLEAN_FILES.items():
        target = dest_dir / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return dest_dir
