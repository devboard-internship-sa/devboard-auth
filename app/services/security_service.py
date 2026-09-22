import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Tuple

from jose import JWTError, jwt
from pwdlib import PasswordHash
from pwdlib.hashers.bcrypt import BcryptHasher

from app.config.settings import settings
from app.exceptions.auth_exceptions import UnauthorizedException
from app.schemas.token import TokenTypeEnum

hash_context = PasswordHash((BcryptHasher(),))


def hash_text(text: str) -> str:
    return hash_context.hash(text)


def verify_password(plain_text: str, hashed_text: str) -> bool:
    return hash_context.verify(plain_text, hashed_text)


def create_token(
    subject: str,
    token_type: str,
    expires_delta: timedelta,
    additional_claims: Dict[str, Any] | None = None,
) -> Tuple[str, datetime, str]:
    """Universal JWT generator."""
    now = datetime.now(timezone.utc)
    expire = now + expires_delta
    token_id = str(uuid.uuid4())

    to_encode: Dict[str, Any] = {
        "sub": subject,
        "type": token_type,
        "jti": token_id,
        "iat": now,
        "exp": expire,
    }

    if additional_claims:
        to_encode.update(additional_claims)

    encoded_token = jwt.encode(
        to_encode,
        settings.JWT_SECRET_KEY.get_secret_value(),
        algorithm=settings.ALGORITHM,
    )

    return encoded_token, expire, token_id


def create_access_token(user_id: str, email: str, role: str) -> str:
    token_str, _, _ = create_token(
        subject=user_id,
        token_type=TokenTypeEnum.ACCESS,
        expires_delta=timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
        additional_claims={"email": email, "global_role": role},
    )
    return token_str


def create_refresh_token(user_id: str) -> Tuple[str, datetime, str]:
    return create_token(
        subject=user_id,
        token_type=TokenTypeEnum.REFRESH,
        expires_delta=timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    )


def create_reset_password_token(user_id: str, email: str) -> str:
    return create_token(
        subject=user_id,
        token_type=TokenTypeEnum.PASSWORD_RESET,
        expires_delta=timedelta(minutes=15),
        additional_claims={"email": email},
    )


def create_email_validation_token(user_id: str, email: str) -> str:
    return create_token(
        subject=user_id,
        token_type=TokenTypeEnum.EMAIL_VALIDATION,
        expires_delta=timedelta(days=1),
        additional_claims={"email": email},
    )


def decode_and_verify_token(
    token_str: str, expected_type: str | None = None
) -> Dict[str, Any]:
    """Decodes and validates any JWT token type."""
    try:
        payload = jwt.decode(
            token_str,
            settings.JWT_SECRET_KEY.get_secret_value(),
            algorithms=[settings.ALGORITHM],
        )

        if expected_type and payload.get("type") != expected_type:
            raise UnauthorizedException(
                f"Invalid token type. Expected '{expected_type}'"
            )

        user_id_str = payload.get("sub")
        if not user_id_str:
            raise UnauthorizedException("Token subject missing")

        uuid.UUID(user_id_str)

        return payload

    except UnauthorizedException:
        raise
    except (JWTError, ValueError):
        raise UnauthorizedException("Invalid or expired token")
