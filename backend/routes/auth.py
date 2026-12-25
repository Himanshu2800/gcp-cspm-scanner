"""JWT authentication endpoints (no hardcoded default passwords)."""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from jose import jwt
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.dependencies import Actor, get_current_actor
from core.config import get_settings
from database.database import get_db
from database.models import User

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=8, max_length=256)


def _hash_password(password: str, salt_hex: str) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 200_000)
    return f"pbkdf2_sha256${salt_hex}${dk.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    if not stored.startswith("pbkdf2_sha256$"):
        return False
    parts = stored.split("$", 2)
    if len(parts) != 3:
        return False
    expected = _hash_password(password, parts[1])
    return hmac.compare_digest(expected, stored)


def create_access_token(subject: str, role: str) -> str:
    settings = get_settings()
    if not settings.has_strong_jwt_secret:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="JWT_SECRET_KEY must be set to a random value of at least 32 characters.",
        )
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=settings.jwt_expire_minutes)
    payload = {"sub": subject, "role": role, "iat": int(now.timestamp()), "exp": int(exp.timestamp())}
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


@router.post("/login")
def login(req: LoginRequest, db: Session = Depends(get_db)):
    settings = get_settings()
    email = req.email.strip().lower()

    # Check DB user first
    user = db.scalars(select(User).where(User.email == email)).first()
    if user is not None and _verify_password(req.password, user.password_hash):
        return {
            "access_token": create_access_token(user.email, user.role.upper()),
            "token_type": "bearer",
            "subject": user.email,
            "role": user.role.upper(),
        }

    # Check env-configured bootstrap admin (never hardcoded)
    if settings.bootstrap_admin_email and settings.bootstrap_admin_password:
        email_ok = hmac.compare_digest(email, settings.bootstrap_admin_email.strip().lower())
        pw_ok = hmac.compare_digest(req.password, settings.bootstrap_admin_password)
        if email_ok and pw_ok:
            return {
                "access_token": create_access_token(email, "ADMIN"),
                "token_type": "bearer",
                "subject": email,
                "role": "ADMIN",
            }

    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials.")


@router.get("/me")
def me(actor: Actor = Depends(get_current_actor)):
    return {"subject": actor.subject, "role": actor.role}
