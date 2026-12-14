"""Create an isolated Supabase auth client for each request."""

import logging
import os
from collections.abc import Iterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI
from supabase import Client, ClientOptions, create_client

load_dotenv(Path(__file__).with_name(".env"))


def settings() -> tuple[str, str]:
    url = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
    key = os.getenv("SUPABASE_KEY", "").strip()
    if not url or not key or "your-project-ref" in url or key.startswith("your_"):
        raise RuntimeError("Set SUPABASE_URL and SUPABASE_KEY in .env")
    if key.startswith("sb_secret_"):
        raise RuntimeError("Use the anon or publishable key in .env")
    return url, key


def get_supabase() -> Iterator[Client]:
    url, key = settings()
    options = ClientOptions(auto_refresh_token=False, persist_session=False)
    client = create_client(url, key, options=options)
    try:
        yield client
    finally:
        client.auth.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    url, key = settings()
    async with httpx.AsyncClient(timeout=10) as http:
        try:
            result = await http.get(f"{url}/auth/v1/settings", headers={"apikey": key})
            result.raise_for_status()
        except httpx.HTTPError:
            raise RuntimeError(
                "Check the Supabase URL, public key and connection"
            ) from None
    logging.getLogger("uvicorn.error").info("Server running and connected to Supabase")
    yield
