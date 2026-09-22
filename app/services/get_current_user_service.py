import uuid

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.config.database import get_db
from app.exceptions.auth_exceptions import (
    NotFoundException,
)
from app.models import User
from app.repositories.user_repository import UserRepository
from app.schemas.token import TokenTypeEnum
from app.services.security_service import decode_and_verify_token

security_scheme = HTTPBearer()


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    """
    Dependency that extracts the Bearer token, decodes the JWT,
    and retrieves the corresponding active user from the database.
    """
    token = credentials.credentials

    payload = decode_and_verify_token(token, expected_type=TokenTypeEnum.ACCESS)
    user_id_str = payload["sub"]

    user_repo = UserRepository(db)
    user = await user_repo.get_by_id(uuid.UUID(user_id_str))

    if (
        not user
        or not user.is_active
        or not user.is_validated
        or user.deleted_at is not None
    ):
        raise NotFoundException("User inactive or not found")

    return user
