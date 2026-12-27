"""Checks sign-up and sign-in against your Supabase project, directly, and prints what Supabase says.

Run from the project folder:
    python tools/check_supabase.py your@email.com

You are asked for the password. Nothing is saved. Tokens and keys are never printed.
Use an email you have not used before to test sign-up, or one you already have to test sign-in.
"""
import getpass
import json
import os
import sys
from pathlib import Path

import httpx
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[1] / ".env")
URL = os.environ.get("SUPABASE_URL", "").rstrip("/")
KEY = os.environ.get("SUPABASE_PUBLISHABLE_KEY", "")
SECRET_FIELDS = {"access_token", "refresh_token", "session"}


def show(label, res):
    try:
        body = res.json()
    except ValueError:
        body = res.text[:200]
    if isinstance(body, dict):
        body = {k: v for k, v in body.items() if k not in SECRET_FIELDS}
    print(f"{label}: HTTP {res.status_code}")
    print("   ", json.dumps(body, ensure_ascii=False)[:400])


def main():
    if not URL or not KEY:
        print("SUPABASE_URL or SUPABASE_PUBLISHABLE_KEY is missing from .env.")
        print("Check that .env is in the project folder and has both lines.")
        return 1
    email = sys.argv[1] if len(sys.argv) > 1 else input("Email: ").strip()
    password = getpass.getpass("Password: ")
    print(f"Project: {URL}")
    headers = {"apikey": KEY, "Content-Type": "application/json"}
    payload = {"email": email, "password": password}
    try:
        show("Sign-up", httpx.post(f"{URL}/auth/v1/signup", headers=headers, json=payload, timeout=15))
        res = httpx.post(f"{URL}/auth/v1/token?grant_type=password", headers=headers, json=payload, timeout=15)
        show("Sign-in", res)
    except httpx.HTTPError as exc:
        print(f"Could not reach Supabase: {type(exc).__name__}: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
