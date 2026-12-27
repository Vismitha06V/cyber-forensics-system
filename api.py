"""Entry point. Run locally with: uvicorn api:app --port 8000

The app itself is built in backend/web/app.py.
Settings such as SUPABASE_URL come from the environment, or from a local .env file
in this folder (never committed; see .env.example).
"""
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")  # does not override variables already set

from backend.web.app import create_app  # noqa: E402

app = create_app()
