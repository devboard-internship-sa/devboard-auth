import uuid

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.config.database import get_db
from app.exceptions.auth_exceptions import (
    UnauthorizedException,
)
from app.models import User
from app.repositories.user_repository import UserRepository
from app.services.security_service import verify_and_decode_access_token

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
    user_id_str = verify_and_decode_access_token(token)

    user_repo = UserRepository(db)
    user = await user_repo.get_by_id(uuid.UUID(user_id_str))

    if not user or not user.is_active or user.deleted_at is not None:
        raise UnauthorizedException("User inactive or not found")

    return user
