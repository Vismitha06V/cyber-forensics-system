"""Start the app for load testing ONLY. Sign-in is faked and limits are raised.

    python loadtest/run_server.py            (serves on http://127.0.0.1:8000)

Never run this on a public host: it accepts the fake accounts from tests/test_api.py.
"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

os.environ.setdefault("API_RATE_LIMIT_PER_MINUTE", "1000000")
os.environ.setdefault("SIGNIN_ATTEMPTS_PER_15MIN", "1000000")
os.environ.setdefault("SUPABASE_URL", "https://example.supabase.test")
os.environ.setdefault("SUPABASE_PUBLISHABLE_KEY", "test-key")

import uvicorn  # noqa: E402

from backend.web import auth  # noqa: E402
from backend.web.app import create_app  # noqa: E402
from tests import test_api as fakes  # noqa: E402

auth.sign_in = fakes.fake_sign_in
auth._fetch_user = fakes.fake_fetch_user
auth.sign_out_remote = fakes.fake_sign_out_remote

app = create_app()

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning")
