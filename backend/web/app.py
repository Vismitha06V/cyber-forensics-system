"""Web app: routes, rate limits, security headers and error handling.

create_app() takes a data folder so tests can run the whole app on small test data.
"""
import logging
import os
from datetime import datetime, timezone
from pathlib import Path  # noqa: F401
from typing import Literal, Optional

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from backend.blockchain.verifier import seal_evidence, verify_csv
from backend.timeline.search import build_index, labels_in, search_events
from backend.timeline.timeline_builder import build_timeline, summary
from backend.web import auth, cases, datasets
from backend.web.logging_setup import configure_logging, read_recent
from backend.web.report import render_report
from backend.web.ratelimit import RateLimiter

ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = ROOT / "frontend"
EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
LIMITED_PREFIXES = ("/timeline", "/verify", "/auth/", "/datasets", "/cases", "/admin")   # rate limited and never cached

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'self'"
    ),
}


class Credentials(BaseModel):
    email: str = Field(pattern=EMAIL_PATTERN, max_length=254)
    password: str = Field(min_length=1, max_length=200)


class NewAccount(BaseModel):
    email: str = Field(pattern=EMAIL_PATTERN, max_length=254)
    password: str = Field(min_length=8, max_length=200)


class PasswordChange(BaseModel):
    new_password: str = Field(min_length=8, max_length=200)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def create_app(data_dir: Optional[str] = None, api_rate_limit: Optional[int] = None) -> FastAPI:
    configure_logging()
    log = logging.getLogger("evidence.api")

    data = Path(data_dir or os.environ.get("DATA_DIR") or ROOT / "data" / "models")
    original_csv = data / "analyzed_evidence.csv"
    tampered_csv = data / "tampered_evidence.csv"
    copies = {"original": original_csv, "tampered": tampered_csv}
    datasets_root = data / "datasets"        # team uploads, one folder each
    cases_root = data / "cases"              # investigations, one folder each

    # Load everything once. Requests never re-read the CSV.
    chain = seal_evidence(str(original_csv))
    timeline = build_timeline(str(original_csv))
    timeline_summary = summary(timeline)
    timeline_index = build_index(timeline)
    timeline_labels = labels_in(timeline)
    verify_cache: dict = {}

    # Sign-in and sign-up: strict. Data and account calls: generous, because many people can share one
    # internet address (a classroom or office). A single page visit makes only a handful of calls.
    login_limiter = RateLimiter(limit=int(os.environ.get("SIGNIN_ATTEMPTS_PER_15MIN", "5")), window_seconds=15 * 60)
    per_minute = api_rate_limit or int(os.environ.get("API_RATE_LIMIT_PER_MINUTE", "600"))
    api_limiter = RateLimiter(limit=per_minute, window_seconds=60)

    app = FastAPI(title="Cyber Forensics Evidence Integrity System", version="0.2.0")

    # Only the page's own origin is trusted. CORS is for local tools, not for other websites.
    origins = [o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()]
    app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True,
                       allow_methods=["GET", "POST", "PUT"], allow_headers=["Content-Type"])

    @app.middleware("http")
    async def limits_and_headers(request: Request, call_next):
        path = request.url.path
        if path.startswith(LIMITED_PREFIXES):
            ip = _client_ip(request)
            if not api_limiter.hit(ip):
                log.warning("rate limited ip=%s path=%s", ip, path)
                return JSONResponse({"detail": "Too many requests. Wait a minute and try again."},
                                    status_code=429, headers=SECURITY_HEADERS)
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if path.startswith(LIMITED_PREFIXES):
            response.headers["Cache-Control"] = "no-store"   # account and evidence answers are never cached
        return response

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception):
        log.exception("unhandled error path=%s", request.url.path)
        return JSONResponse({"detail": "Something went wrong on the server. The error has been logged."},
                            status_code=500, headers=SECURITY_HEADERS)

    # ---- Health (public, reveals no evidence) ----

    chain_ok, chain_message = chain.verify()
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    @app.get("/health")
    def health():
        """Public, and it reveals no evidence. Used by uptime checks and the deploy platform."""
        return {
            "status": "ok" if chain_ok else "degraded",
            "chain_intact": chain_ok,
            "blocks": len(chain.blocks),
            "supabase_configured": bool(os.environ.get("SUPABASE_URL") and os.environ.get("SUPABASE_PUBLISHABLE_KEY")),
            "started_at": started_at,
        }

    @app.get("/admin/logs")
    def admin_logs(lines: int = Query(200, ge=1, le=1000), user: auth.User = Depends(auth.require_role("admin"))):
        """The recent server log, for administrators only. Log lines never hold passwords, tokens or emails."""
        log.info("log viewed user=%s", user.id)
        return {"file": "app.log", "lines": [line.rstrip("\n") for line in read_recent(lines)]}

    # ---- Accounts ----

    @app.post("/auth/login")
    def login(creds: Credentials, request: Request):
        ip = _client_ip(request)
        if not login_limiter.hit(ip):
            log.warning("sign-in rate limited ip=%s", ip)
            raise HTTPException(status_code=429, detail="Too many sign-in attempts. Try again in 15 minutes.")
        try:
            result = auth.sign_in(creds.email, creds.password)
        except auth.EmailNotConfirmed:
            raise HTTPException(status_code=403, detail=(
                "This account's email is not confirmed yet. Open the confirmation email from Supabase, "
                "or turn off 'Confirm email' in the Supabase dashboard."))
        except auth.AuthUnavailable:
            log.exception("sign-in service unavailable")
            raise HTTPException(status_code=503, detail="Sign-in is temporarily unavailable.")
        if result is None:
            log.warning("failed sign-in ip=%s", ip)          # the email is not logged
            raise HTTPException(status_code=401, detail="Email or password is incorrect.")

        user = auth.user_from_payload(result["user"])
        auth.remember(result["access_token"], user)
        log.info("sign-in ok user=%s role=%s", user.id, user.role)

        response = JSONResponse({"user": {"email": user.email, "role": user.role, "team": user.team}})
        auth.set_session_cookie(response, result["access_token"], result.get("expires_in", auth.SESSION_SECONDS))
        return response

    @app.post("/auth/register")
    def register(account: NewAccount, request: Request):
        ip = _client_ip(request)
        if not login_limiter.hit(ip):
            raise HTTPException(status_code=429, detail="Too many attempts. Try again in 15 minutes.")
        try:
            result = auth.sign_up(account.email, account.password)
        except auth.AuthUnavailable as exc:
            log.warning("registration unavailable: %s", exc)  # the reason only, never the password
            raise HTTPException(status_code=503, detail="Registration is temporarily unavailable.")
        if result["status"] not in (200, 201):
            message = (result["body"].get("msg") or result["body"].get("message") or "")
            log.info("registration refused status=%s supabase_message=%s", result["status"], message)
            if "already" in message.lower():
                raise HTTPException(status_code=409, detail="An account with this email already exists.")
            raise HTTPException(status_code=400, detail="The account could not be created. Check the email and password.")
        log.info("account created")
        return {"message": "Account created. If email confirmation is on, check your inbox before signing in."}

    @app.post("/auth/logout")
    def logout(request: Request):
        token = request.cookies.get(auth.COOKIE_NAME)
        if token:
            auth.forget(token)
            auth.sign_out_remote(token)
        response = JSONResponse({"status": "signed out"})
        auth.clear_session_cookie(response)
        log.info("sign-out")
        return response

    @app.get("/auth/me")
    def me(user: auth.User = Depends(auth.current_user)):
        return {"email": user.email, "role": user.role, "team": user.team}

    @app.put("/auth/password")
    def change_password(body: PasswordChange, request: Request, user: auth.User = Depends(auth.current_user)):
        token = request.cookies.get(auth.COOKIE_NAME)
        if not auth.change_password(token, body.new_password):
            raise HTTPException(status_code=400, detail="The password could not be changed. Sign in again and retry.")
        log.info("password changed user=%s", user.id)
        return {"status": "changed"}

    # ---- Data (signed in, with roles) ----

    @app.get("/timeline")
    def get_timeline(q: str = Query("", max_length=100),
                     label: Optional[str] = Query(None, max_length=40),
                     anomalies: bool = False,
                     offset: int = Query(0, ge=0, le=1_000_000),
                     limit: int = Query(100, ge=1, le=500),
                     user: auth.User = Depends(auth.require_role("viewer"))):
        events, matched = search_events(timeline, timeline_index, text=q, label=label,
                                        anomalies_only=anomalies, offset=offset, limit=limit)
        return {"summary": timeline_summary, "events": events, "matched": matched,
                "offset": offset, "limit": limit, "labels": timeline_labels}

    @app.get("/verify")
    def verify(copy: Literal["original", "tampered"] = "original",
               user: auth.User = Depends(auth.require_role("investigator"))):
        """Check one of the two known copies against the sealed chain. Visitors cannot pass a path."""
        if copy not in verify_cache:
            path = copies[copy]
            if not path.exists():
                raise HTTPException(status_code=404, detail="Tampered copy not found. Run demo_tampering.py first.")
            verify_cache[copy] = verify_csv(chain, str(path))
        result = verify_cache[copy]
        log.info("verification user=%s copy=%s altered=%d", user.id, copy, result["altered_count"])
        return result

    # ---- Team datasets (upload and check need an investigator; each team sees only its own) ----

    async def _read_upload(file: UploadFile) -> bytes:
        content = await file.read(datasets.MAX_UPLOAD_BYTES + 1)
        if len(content) > datasets.MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="The file is larger than 25 MB.")
        return content

    @app.get("/datasets")
    def list_datasets(user: auth.User = Depends(auth.require_role("viewer"))):
        return {"team": user.team, "datasets": datasets.list_visible(datasets_root, user)}

    @app.post("/datasets")
    async def upload_dataset(name: str = Form(..., max_length=datasets.NAME_MAX),
                             file: UploadFile = File(...),
                             user: auth.User = Depends(auth.require_role("investigator"))):
        if not user.team:
            raise HTTPException(status_code=403, detail="Your account has no team yet. Ask an admin to set one.")
        content = await _read_upload(file)
        try:
            meta = await run_in_threadpool(datasets.store_upload, datasets_root, name, user, content)
        except datasets.DatasetError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.message)
        log.info("dataset uploaded user=%s team=%s dataset=%s rows=%d", user.id, user.team, meta["id"], meta["rows"])
        return meta

    @app.post("/datasets/{dataset_id}/check")
    async def check_dataset(dataset_id: str, file: UploadFile = File(...),
                            format: Literal["json", "report"] = "json",
                            user: auth.User = Depends(auth.require_role("investigator"))):
        meta = datasets.load_meta(datasets_root, dataset_id)
        if meta is None or not datasets.can_see(user, meta):
            raise HTTPException(status_code=404, detail="Dataset not found.")   # same answer whether or not it exists
        content = await _read_upload(file)
        try:
            result = await run_in_threadpool(datasets.check_copy, datasets_root, meta, content, user.email, format)
        except datasets.DatasetError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.message)
        log.info("dataset check user=%s dataset=%s altered=%d format=%s",
                 user.id, dataset_id, result["altered_count"], format)
        if format == "json":
            return result
        custody = datasets.read_custody(datasets_root, dataset_id)
        custody_ok, custody_message = datasets.verify_custody(custody)
        page = render_report(meta, result, custody, custody_message,
                             copy_name=(file.filename or "copy.csv")[:120], actor=user.email,
                             generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        return HTMLResponse(page, headers={
            "Content-Disposition": f'attachment; filename="evidence-check-report-{dataset_id[:8]}.html"',
            "Cache-Control": "no-store",
        })

    @app.get("/datasets/{dataset_id}/custody")
    def dataset_custody(dataset_id: str, user: auth.User = Depends(auth.require_role("viewer"))):
        meta = datasets.load_meta(datasets_root, dataset_id)
        if meta is None or not datasets.can_see(user, meta):
            raise HTTPException(status_code=404, detail="Dataset not found.")
        entries = datasets.read_custody(datasets_root, dataset_id)
        intact, message = datasets.verify_custody(entries)
        return {"dataset_id": dataset_id, "intact": intact, "message": message, "entries": entries}

    # ---- Cases (group datasets for one investigation) ----

    @app.get("/cases")
    def list_cases(user: auth.User = Depends(auth.require_role("viewer"))):
        return {"cases": cases.list_visible(cases_root, user)}

    @app.post("/cases")
    def create_case(title: str = Form(..., max_length=cases.TITLE_MAX),
                    description: str = Form("", max_length=cases.DESCRIPTION_MAX),
                    user: auth.User = Depends(auth.require_role("investigator"))):
        if not user.team:
            raise HTTPException(status_code=403, detail="Your account has no team yet. Ask an admin to set one.")
        try:
            case = cases.create_case(cases_root, user, title, description)
        except cases.CaseError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.message)
        log.info("case created user=%s case=%s", user.id, case["id"])
        return cases.case_view(datasets_root, case)

    @app.get("/cases/{case_id}")
    def get_case(case_id: str, user: auth.User = Depends(auth.require_role("viewer"))):
        case = cases.load_case(cases_root, case_id)
        if case is None or not cases.can_see(user, case):
            raise HTTPException(status_code=404, detail="Case not found.")
        return cases.case_view(datasets_root, case)

    @app.post("/cases/{case_id}/datasets")
    def add_to_case(case_id: str, dataset_id: str = Form(..., max_length=32),
                    user: auth.User = Depends(auth.require_role("investigator"))):
        case = cases.load_case(cases_root, case_id)
        if case is None or not cases.can_see(user, case):
            raise HTTPException(status_code=404, detail="Case not found.")
        meta = datasets.load_meta(datasets_root, dataset_id)
        if meta is None or not datasets.can_see(user, meta):
            raise HTTPException(status_code=404, detail="Dataset not found.")
        try:
            cases.add_dataset(cases_root, datasets_root, case, meta, user)
        except cases.CaseError as exc:
            raise HTTPException(status_code=exc.status, detail=exc.message)
        log.info("dataset added to case user=%s case=%s dataset=%s", user.id, case_id, dataset_id)
        return cases.case_view(datasets_root, case)

    # The page itself. Mounted last so the routes above take priority.
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
    return app
