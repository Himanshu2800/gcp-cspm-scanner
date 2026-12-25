"""FastAPI dependencies: fail-closed JWT/IAP auth, RBAC, and AI rate limiting."""

from __future__ import annotations

import os
import time
from collections import defaultdict, deque
from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, Request, status
from jose import JWTError, jwt

from core.config import get_settings

ROLE_RANK = {"VIEWER": 1, "ANALYST": 2, "ADMIN": 3}
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "testclient"})

_ai_calls: dict[str, deque[float]] = defaultdict(deque)


@dataclass(frozen=True)
class Actor:
    subject: str
    role: str


def _verify_iap_jwt(iap_assertion: str, audience: str) -> Actor:
    if not audience:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="IAP_AUDIENCE must be configured when AUTH_MODE=iap.",
        )
    try:
        from google.auth.transport import requests as google_requests
        from google.oauth2 import id_token

        claims = id_token.verify_token(
            iap_assertion,
            google_requests.Request(),
            audience=audience,
            certs_url="https://www.gstatic.com/iap/verify/public_key",
        )
        issuer = str(claims.get("iss") or "")
        if issuer != "https://cloud.google.com/iap":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid IAP issuer.")
        email = str(claims.get("email") or "").strip()
        if not email:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing IAP email claim.")
        # Least-privilege default: grant ANALYST unless configured as bootstrap admin email.
        settings = get_settings()
        role = "ADMIN" if (settings.bootstrap_admin_email and email.lower() == settings.bootstrap_admin_email.lower()) else "ANALYST"
        return Actor(subject=email, role=role)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Invalid IAP assertion: {exc}") from exc


def get_current_actor(
    request: Request,
    authorization: str | None = Header(default=None),
    x_goog_iap_jwt_assertion: str | None = Header(default=None),
) -> Actor:
    settings = get_settings()
    mode = settings.auth_mode.lower().strip()

    if mode == "iap":
        if not x_goog_iap_jwt_assertion:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing X-Goog-IAP-JWT-Assertion header.",
            )
        return _verify_iap_jwt(x_goog_iap_jwt_assertion.strip(), settings.iap_audience)

    if mode == "dev_local":
        # Hard-refuse dev_local on Cloud Run or without explicit opt-in or off loopback.
        client_host = request.client.host if request.client else ""
        if (
            os.environ.get("K_SERVICE")
            or not settings.allow_insecure_dev_local
            or client_host not in LOOPBACK_HOSTS
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="dev_local mode is disabled; configure AUTH_MODE=jwt or AUTH_MODE=iap.",
            )
        if not authorization:
            return Actor(subject="local-dev", role="VIEWER")

    # Default fail-closed JWT verification
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token.")

    if not settings.has_strong_jwt_secret:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="JWT_SECRET_KEY must be set to a random value of at least 32 characters.",
        )

    token = authorization.split(" ", 1)[1].strip()
    try:
        payload = jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])
        sub = str(payload.get("sub") or "")
        role = str(payload.get("role") or "").upper()
        if not sub or role not in ROLE_RANK:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token claims.")
        return Actor(subject=sub, role=role)
    except JWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token.") from exc


def require_role(min_role: str):
    needed = ROLE_RANK[min_role]

    def _checker(actor: Actor = Depends(get_current_actor)) -> Actor:
        if ROLE_RANK.get(actor.role, 0) < needed:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Requires role {min_role}.")
        return actor

    return _checker


def enforce_ai_rate_limit(actor: Actor = Depends(require_role("ANALYST"))) -> Actor:
    settings = get_settings()
    now = time.monotonic()
    window = _ai_calls[actor.subject]
    while window and now - window[0] > 60.0:
        window.popleft()
    if len(window) >= settings.api_rate_limit_ai_per_min:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="AI rate limit exceeded.")
    window.append(now)
    return actor
