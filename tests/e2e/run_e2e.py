"""Browser test of the whole page against a real running server.

Run from the project root:  python tests/e2e/run_e2e.py
Needs Google Chrome installed and Playwright (pip install playwright).
Set CHROME_PATH if Chrome is not at the default Linux location.

Supabase is replaced by the same fake used in tests/test_api.py, so no real account is touched.
"""
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import numpy as np          # noqa: E402
import pandas as pd         # noqa: E402
import uvicorn              # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

from backend.web import auth                    # noqa: E402
from backend.web.app import create_app          # noqa: E402
from tests import test_api as fakes             # noqa: E402

PORT = 8765
BASE = f"http://127.0.0.1:{PORT}"
CHROME = os.environ.get("CHROME_PATH", "/usr/bin/google-chrome")
results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""))


def make_data(folder: Path):
    labels = ["Normal Traffic", "DoS", "DDoS", "Port Scanning", "Brute Force"]
    cats = dict(zip(labels, ["normal_traffic", "dos", "ddos", "port_scan", "brute_force"]))
    n = 2500
    df = pd.DataFrame({"source_row": range(n), "label": [labels[i % 5] for i in range(n)]})
    df["predicted_label"] = df["label"]
    df["category"] = df["label"].map(cats)
    df["severity"] = "low"
    df["is_anomaly"] = np.arange(n) % 10 == 0
    df["anomaly_score"] = -0.1
    df.to_csv(folder / "analyzed_evidence.csv", index=False)
    t = df.copy()
    for r in fakes.TAMPER_ROWS:
        t.loc[r, "label"] = "Normal Traffic" if t.loc[r, "label"] != "Normal Traffic" else "DoS"
    t.to_csv(folder / "tampered_evidence.csv", index=False)


def start_server(data_dir: Path):
    os.environ["SUPABASE_URL"] = "https://example.supabase.test"
    os.environ["SUPABASE_PUBLISHABLE_KEY"] = "test-key"
    auth.sign_in = fakes.fake_sign_in
    auth._fetch_user = fakes.fake_fetch_user
    auth.sign_out_remote = fakes.fake_sign_out_remote
    auth.sign_up = fakes.fake_sign_up
    auth.change_password = lambda token, pw: True
    app = create_app(str(data_dir))
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=PORT, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        try:
            import httpx
            if httpx.get(f"{BASE}/health", timeout=1).status_code == 200:
                return server
        except Exception:
            time.sleep(0.1)
    raise RuntimeError("server did not start")


def sign_in(page, email, password):
    page.fill("#email", email)
    page.fill("#password", password)
    page.click("#signin-submit")


def main():
    fakes.TOKENS.clear()
    workdir = Path(tempfile.mkdtemp())
    make_data(workdir)
    start_server(workdir)

    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])

        # ---- Fresh visit: nothing protected is shown ----
        ctx = browser.new_context()
        page = ctx.new_page()
        console_errors = []
        page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" and "favicon" not in m.text and "Failed to load resource" not in m.text else None)
        page.on("pageerror", lambda e: console_errors.append(str(e)))
        page.goto(BASE + "/")
        page.wait_for_selector("#view-signin:not([hidden])")
        check("fresh visit shows sign-in", page.is_visible("#view-signin"))
        check("fresh visit hides home", not page.is_visible("#view-home"))
        check("no sign-out button before sign-in", not page.is_visible("#signoutBtn"))

        # ---- Wrong password ----
        sign_in(page, "analyst@example.test", "wrong-password")
        page.wait_for_selector("#signin-msg:has-text('incorrect')")
        check("wrong password shows the generic message", "Email or password is incorrect." in page.text_content("#signin-msg"))
        check("wrong password keeps protected pages hidden", not page.is_visible("#view-home"))

        # ---- Sign in as investigator ----
        sign_in(page, "analyst@example.test", "analyst-pass-1")
        page.wait_for_selector("#view-home:not([hidden])")
        check("correct password opens home", page.is_visible("#view-home"))
        check("account email shown in the top bar", "analyst@example.test" in page.text_content("#accountLabel"))
        cookies = page.evaluate("document.cookie")
        check("session token is not readable by page script", "ei_session" not in cookies, cookies)

        # ---- Timeline ----
        page.click("button.index-row[data-go='timeline']")
        page.wait_for_selector("#events tbody tr")
        rows = page.locator("#events tbody tr").count()
        check("timeline shows 100 event rows", rows == 100, str(rows))
        check("timeline summary has the total", "2,500" in page.text_content("#cards"))
        page.click("#backBtn")
        page.wait_for_selector("#view-home:not([hidden])")
        check("Back returns to home", page.is_visible("#view-home"))

        # ---- Integrity ----
        page.click("button.index-row[data-go='integrity']")
        page.click("[data-action='verify-original']")
        page.wait_for_selector("#verdict:has-text('no changes')")
        check("original verifies with no changes", "no changes detected" in page.text_content("#verdict"))
        page.click("[data-action='verify-tampered']")
        page.wait_for_selector("#verdict:has-text('altered')")
        check("tampered copy reports 3 altered rows", "3 altered row(s)" in page.text_content("#verdict"))
        raw_text = page.text_content("#verifyRaw")
        check("raw result lists the altered rows", all(str(r) in raw_text for r in fakes.TAMPER_ROWS), raw_text[:200])
        page.click("#backBtn")

        # ---- Settings and theme ----
        page.click("#settingsBtn")
        page.wait_for_selector("#view-settings:not([hidden])")
        check("settings shows the account email", "analyst@example.test" in page.text_content("#settingsName"))
        page.click("[data-action='theme'][data-value='light']")
        check("light theme applied", page.evaluate("document.documentElement.dataset.theme") == "light")
        page.click("[data-action='theme'][data-value='dark']")
        check("dark theme applied again", page.evaluate("document.documentElement.dataset.theme") == "dark")
        page.fill("#newPassword", "short")
        page.fill("#confirmPassword", "different")
        page.click("#password-form button[type=submit]")
        page.wait_for_selector("#passwordMsg:has-text('do not match')")
        check("mismatched passwords are refused", "do not match" in page.text_content("#passwordMsg"))

        # ---- Sign out ----
        page.click("#view-settings [data-action='sign-out']")
        page.wait_for_selector("#view-signin:not([hidden])")
        check("sign out returns to sign-in", page.is_visible("#view-signin"))
        page.goto(BASE + "/?after-signout=1")
        page.wait_for_selector("#view-signin:not([hidden])")
        check("after sign out, a fresh load does not show home", not page.is_visible("#view-home"))
        check("no console errors on the page", not console_errors, "; ".join(console_errors)[:300])
        ctx.close()

        # ---- Viewer account cannot verify ----
        ctx = browser.new_context()
        page = ctx.new_page()
        page.goto(BASE + "/")
        page.wait_for_selector("#view-signin:not([hidden])")
        sign_in(page, "viewer@example.test", "viewer-pass-1")
        page.wait_for_selector("#view-home:not([hidden])")
        page.click("button.index-row[data-go='integrity']")
        page.click("[data-action='verify-tampered']")
        page.wait_for_selector("#verifyStatus.error")
        check("viewer is refused verification", "does not have access" in page.text_content("#verifyStatus"))
        ctx.close()

        browser.close()

    failed = [name for name, ok in results if not ok]
    print(f"\n{len(results) - len(failed)} of {len(results)} browser checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
