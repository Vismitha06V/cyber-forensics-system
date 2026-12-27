"""Accounts and sessions through Supabase Auth.

The browser never sees the Supabase secret and never stores the access token in JavaScript.
The token lives in an HttpOnly cookie. Each protected request checks the token with Supabase;
the answer is cached for a short time so that many visitors do not each cause a Supabase call.
"""
import hashlib
import logging
import os
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

import httpx
from fastapi import Depends, HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool

log = logging.getLogger("evidence.auth")

COOKIE_NAME = "ei_session"
SESSION_SECONDS = 8 * 60 * 60          # 8 hours, the session length agreed for this project
USER_CACHE_SECONDS = 60                # how long a validated token is trusted before re-checking
ROLE_RANK = {"viewer": 1, "investigator": 2, "admin": 3}
DEFAULT_ROLE = "viewer"                # least privilege for any account without a role set
TIMEOUT = httpx.Timeout(10.0)


class AuthUnavailable(Exception):
    """Supabase is not configured or could not be reached."""


class EmailNotConfirmed(Exception):
    """The account exists and the password is right, but the email has not been confirmed yet."""


@dataclass(frozen=True)
class User:
    id: str
    email: str
    role: str
    team: str = ""          # set by an admin in app_metadata; users cannot change it themselves


def _config() -> tuple[str, str]:
    url = os.environ.get("SUPABASE_URL", "").rstrip("/")
    key = os.environ.get("SUPABASE_PUBLISHABLE_KEY", "")
    if not url or not key:
        raise AuthUnavailable("SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY are not set")
    return url, key


def _headers(key: str, token: Optional[str] = None) -> dict:
    headers = {"apikey": key, "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _role_of(payload: dict) -> str:
    role = (payload.get("app_metadata") or {}).get("role", DEFAULT_ROLE)
    return role if role in ROLE_RANK else DEFAULT_ROLE


def _team_of(payload: dict) -> str:
    team = (payload.get("app_metadata") or {}).get("team", "")
    return team.strip()[:80] if isinstance(team, str) else ""


def user_from_payload(payload: dict) -> User:
    return User(id=payload.get("id", ""), email=payload.get("email", ""),
                role=_role_of(payload), team=_team_of(payload))


def _token_key(token: str) -> str:
    """Cache by a hash so raw tokens are never kept as dictionary keys."""
    return hashlib.sha256(token.encode()).hexdigest()


# ---- Supabase calls -------------------------------------------------------

def sign_in(email: str, password: str) -> Optional[dict]:
    """Return {'access_token', 'expires_in', 'user'}, None for wrong credentials,
    or raise EmailNotConfirmed when the account exists but its email is not confirmed yet."""
    url, key = _config()
    try:
        res = httpx.post(f"{url}/auth/v1/token?grant_type=password",
                         headers=_headers(key), json={"email": email, "password": password}, timeout=TIMEOUT)
    except httpx.HTTPError as exc:
        raise AuthUnavailable("Supabase could not be reached") from exc
    if res.status_code in (400, 401, 422):
        # Supabase uses HTTP 400 for both a wrong password and an unconfirmed email. The error code tells them apart.
        try:
            code = (res.json() or {}).get("error_code", "")
        except ValueError:
            code = ""
        log.info("sign-in refused by Supabase status=%s code=%s", res.status_code, code or "none")
        if code == "email_not_confirmed":
            raise EmailNotConfirmed()
        return None
    if res.status_code != 200:
        raise AuthUnavailable(f"Supabase returned HTTP {res.status_code}")
    return res.json()


def sign_up(email: str, password: str) -> dict:
    """Create an account. Returns Supabase's answer, including whether a session was issued."""
    url, key = _config()
    try:
        res = httpx.post(f"{url}/auth/v1/signup", headers=_headers(key),
                         json={"email": email, "password": password}, timeout=TIMEOUT)
    except httpx.HTTPError as exc:
        raise AuthUnavailable("Supabase could not be reached") from exc
    body = res.json() if res.content else {}
    return {"status": res.status_code, "body": body}


def sign_out_remote(token: str) -> None:
    """Best effort: tell Supabase the session is over. Failure does not block the logout."""
    try:
        url, key = _config()
        httpx.post(f"{url}/auth/v1/logout", headers=_headers(key, token), timeout=TIMEOUT)
    except (AuthUnavailable, httpx.HTTPError):
        log.warning("remote sign-out could not be confirmed")


def change_password(token: str, new_password: str) -> bool:
    url, key = _config()
    try:
        res = httpx.put(f"{url}/auth/v1/user", headers=_headers(key, token),
                        json={"password": new_password}, timeout=TIMEOUT)
    except httpx.HTTPError as exc:
        raise AuthUnavailable("Supabase could not be reached") from exc
    return res.status_code == 200


def _fetch_user(token: str) -> Optional[User]:
    url, key = _config()
    try:
        res = httpx.get(f"{url}/auth/v1/user", headers=_headers(key, token), timeout=TIMEOUT)
    except httpx.HTTPError as exc:
        raise AuthUnavailable("Supabase could not be reached") from exc
    if res.status_code != 200:
        return None
    return user_from_payload(res.json())


# ---- Short cache of validated sessions -----------------------------------

_cache: dict = {}
_cache_lock = threading.Lock()


def remember(token: str, user: User) -> None:
    with _cache_lock:
        _cache[_token_key(token)] = (time.monotonic() + USER_CACHE_SECONDS, user)


def forget(token: str) -> None:
    with _cache_lock:
        _cache.pop(_token_key(token), None)


def validated_user(token: str) -> Optional[User]:
    key = _token_key(token)
    now = time.monotonic()
    with _cache_lock:
        hit = _cache.get(key)
        if hit and hit[0] > now:
            return hit[1]
    user = _fetch_user(token)
    if user is not None:
        remember(token, user)
    else:
        forget(token)
    return user


# ---- Cookie and FastAPI dependencies --------------------------------------

def _cookie_secure() -> bool:
    return os.environ.get("COOKIE_SECURE", "0") == "1"


def set_session_cookie(response: Response, token: str, expires_in: int) -> None:
    response.set_cookie(COOKIE_NAME, token, max_age=min(int(expires_in or SESSION_SECONDS), SESSION_SECONDS),
                        httponly=True, secure=_cookie_secure(), samesite="strict", path="/")


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(COOKIE_NAME, path="/", httponly=True, secure=_cookie_secure(), samesite="strict")


def _cached_user(token: str) -> Optional[User]:
    """Fast path: a recently validated session. No network, no thread hop."""
    with _cache_lock:
        hit = _cache.get(_token_key(token))
    if hit and hit[0] > time.monotonic():
        return hit[1]
    return None


async def current_user(request: Request) -> User:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        raise HTTPException(status_code=401, detail="Please sign in.")
    user = _cached_user(token)
    if user is None:
        try:
            # Slow path: ask Supabase, off the event loop so other visitors are not held up.
            user = await run_in_threadpool(validated_user, token)
        except AuthUnavailable:
            raise HTTPException(status_code=503, detail="Sign-in is temporarily unavailable.")
    if user is None:
        raise HTTPException(status_code=401, detail="Your session has ended. Please sign in again.")
    return user


def require_role(minimum: str) -> Callable:
    async def dependency(user: User = Depends(current_user)) -> User:
        if ROLE_RANK.get(user.role, 0) < ROLE_RANK[minimum]:
            log.warning("access denied user=%s role=%s needed=%s", user.id, user.role, minimum)
            raise HTTPException(status_code=403, detail="Your account does not have access to this.")
        return user
    return dependency
