import uuid
from datetime import datetime, timedelta, timezone

from jose import jwt
from pwdlib import PasswordHash
from pwdlib.hashers.bcrypt import BcryptHasher

from app.config.settings import settings

hash = PasswordHash((BcryptHasher(),))


def hash_text(text: str) -> str:
    return hash.hash(text)


def verify_password(plain_text: str, hashed_text: str) -> bool:
    return hash.verify(plain_text, hashed_text)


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
