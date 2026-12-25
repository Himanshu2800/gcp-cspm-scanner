"""FastAPI dependencies: DB session, AuthN/RBAC, and lightweight AI rate limiting."""

from __future__ import annotations

import os
import time
from collections import defaultdict, deque
from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, status
from jose import JWTError, jwt

from core.config import get_settings

ROLE_RANK = {"VIEWER": 1, "ANALYST": 2, "ADMIN": 3}

_ai_calls: dict[str, deque[float]] = defaultdict(deque)


@dataclass(frozen=True)
class Actor:
    subject: str
    role: str


def get_current_actor(authorization: str | None = Header(default=None)) -> Actor:
    settings = get_settings()
    if not authorization:
        # K_SERVICE is set by Cloud Run: never grant anonymous admin there.
        if settings.auth_mode == "dev_local" and not os.getenv("K_SERVICE"):
            return Actor(subject="local-admin", role="ADMIN")
        if settings.auth_mode == "demo_readonly":
            return Actor(subject="anonymous", role="VIEWER")

    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")

    secret = settings.jwt_secret_key
    if len(secret) < 32 or secret.startswith("change-me"):
        raise HTTPException(status_code=503, detail="Server JWT_SECRET_KEY is not configured")

    token = authorization.split(" ", 1)[1].strip()
    try:
        payload = jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])
        sub = str(payload.get("sub") or "")
        role = str(payload.get("role") or "VIEWER").upper()
        if not sub or role not in ROLE_RANK:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token claims")
        return Actor(subject=sub, role=role)
    except JWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token") from exc


def require_role(min_role: str):
    needed = ROLE_RANK[min_role]

    def _checker(actor: Actor = Depends(get_current_actor)) -> Actor:
        if ROLE_RANK.get(actor.role, 0) < needed:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Requires role {min_role}")
        return actor

    return _checker


def enforce_ai_rate_limit(actor: Actor = Depends(require_role("ANALYST"))) -> Actor:
    settings = get_settings()
    now = time.monotonic()
    window = _ai_calls[actor.subject]
    while window and now - window[0] > 60.0:
        window.popleft()
    if len(window) >= settings.api_rate_limit_ai_per_min:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="AI rate limit exceeded")
    window.append(now)
    return actor
