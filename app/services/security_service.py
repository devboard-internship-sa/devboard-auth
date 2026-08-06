import uuid
from datetime import datetime, timedelta, timezone

from jose import JWTError, jwt
from pwdlib import PasswordHash
from pwdlib.hashers.bcrypt import BcryptHasher

from app.config.settings import settings
from app.exceptions.auth_exceptions import (
    UnauthorizedException,
)

hash_context = PasswordHash((BcryptHasher(),))

def hash_text(text: str) -> str:
    return hash_context.hash(text)

def verify_password(plain_text: str, hashed_text: str) -> bool:
    return hash_context.verify(plain_text, hashed_text)

def create_access_token(data: dict, expires_delta: timedelta | None = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    to_encode.update({"exp": expire})
    return jwt.encode(
        to_encode,
        settings.JWT_SECRET_KEY.get_secret_value(),
        algorithm=settings.ALGORITHM,
    )

def create_refresh_token(
    user_id: str, expires_delta: timedelta | None = None
) -> tuple[str, datetime, str]:
    token_id = str(uuid.uuid4())
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    )
    to_encode = {"sub": user_id, "jti": token_id, "type": "refresh", "exp": expire}
    encoded_token = jwt.encode(
        to_encode,
        settings.JWT_SECRET_KEY.get_secret_value(),
        algorithm=settings.ALGORITHM,
    )
    return encoded_token, expire, token_id

def verify_and_decode_refresh_token(token_str: str) -> tuple[str, str]:
    try:
        payload = jwt.decode(
            token_str,
            settings.JWT_SECRET_KEY.get_secret_value(),
            algorithms=[settings.ALGORITHM],
        )
        if payload.get("type") != "refresh":
            raise UnauthorizedException("Invalid token type")
        user_id_str = payload.get("sub")
        if not user_id_str:
            raise UnauthorizedException("Token subject missing")
        uuid.UUID(user_id_str)
        return user_id_str, payload.get("jti")
    except (JWTError, ValueError):
        raise UnauthorizedException("Invalid or expired refresh token")

def verify_and_decode_access_token(token_str: str) -> str:
    try:
        payload = jwt.decode(
            token_str,
            settings.JWT_SECRET_KEY.get_secret_value(),
            algorithms=[settings.ALGORITHM],
        )
        user_id_str: str = payload.get("sub")
        if not user_id_str:
            raise UnauthorizedException("Token subject missing")
        return user_id_str
    except (JWTError, ValueError):
        raise UnauthorizedException("Could not validate credentials")