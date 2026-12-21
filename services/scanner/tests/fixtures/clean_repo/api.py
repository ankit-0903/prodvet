import os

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
