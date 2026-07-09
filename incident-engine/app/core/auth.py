from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel

logger = logging.getLogger(__name__)

SECRET_KEY = os.getenv("JWT_SECRET_KEY", "change-me-in-production-use-a-real-secret")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

try:
    pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
    _ = pwd_context.hash("test")
except Exception:
    import hashlib
    logger.warning("bcrypt unavailable — falling back to SHA-256 hashing")

    class _FallbackPwdContext:
        @staticmethod
        def hash(secret: str) -> str:
            return "sha256:" + hashlib.sha256(secret.encode()).hexdigest()

        @staticmethod
        def verify(secret: str, hashed: str) -> bool:
            if hashed.startswith("sha256:"):
                return hashed == "sha256:" + hashlib.sha256(secret.encode()).hexdigest()
            return False

    pwd_context = _FallbackPwdContext()  # type: ignore

security = HTTPBearer(auto_error=False)

API_KEYS: dict[str, str] = {}
_api_key_hashed = os.getenv("API_KEY_HASHED")
if _api_key_hashed:
    API_KEYS["default"] = _api_key_hashed


class AuthUser(BaseModel):
    username: str
    role: str = "analyst"


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta | None = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


async def verify_api_key(api_key: str) -> bool:
    for stored_key in API_KEYS.values():
        if verify_password(api_key, stored_key):
            return True
    return api_key == os.getenv("API_KEY_PLAINTEXT", "")


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
) -> AuthUser:
    if os.getenv("DISABLE_AUTH", "").lower() in ("1", "true", "yes"):
        return AuthUser(username="anonymous", role="admin")

    if request.url.path == "/health":
        return AuthUser(username="healthcheck", role="admin")

    if credentials:
        token = credentials.credentials
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
            username: str = payload.get("sub", "")
            role: str = payload.get("role", "analyst")
            if username:
                return AuthUser(username=username, role=role)
        except JWTError:
            pass

        if await verify_api_key(token):
            return AuthUser(username="api-key-user", role="admin")

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing authentication credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_role(*roles: str):
    async def _check(user: AuthUser = Depends(get_current_user)) -> AuthUser:
        if user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires one of {roles}, got '{user.role}'",
            )
        return user
    return _check
