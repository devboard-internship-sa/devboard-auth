import uuid

from fastapi import APIRouter, Depends, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.config.database import get_db
from app.schemas.token import RefreshRequest, TokenResponse
from app.schemas.user import UserLogin, UserRegister
from app.services.auth_service import AuthService

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post(
    "/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED
)
async def register(
    user: UserRegister, db: AsyncSession = Depends(get_db)
) -> TokenResponse:
    """Register a new user and return access and refresh tokens."""
    auth_service = AuthService(db)
    return await auth_service.register_user(user)


@router.post("/login", response_model=TokenResponse)
async def login(user: UserLogin, db: AsyncSession = Depends(get_db)) -> TokenResponse:
    """Authenticate user credentials and return access and refresh tokens."""
    auth_service = AuthService(db)
    return await auth_service.login_user(user)


@router.post("/refresh")
async def refresh_tokens(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    """Validate an active refresh token and issue a new access token."""
    auth_service = AuthService(db)
    return await auth_service.refresh_tokens(body.refresh_token)


@router.post("/logout")
async def logout(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    """Revoke the provided refresh token to invalidate the single user session."""
    auth_service = AuthService(db)
    return await auth_service.logout(body.refresh_token)


@router.post("/logout/all")
async def logout_all(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    """Revoke all active refresh tokens associated with the user account."""
    auth_service = AuthService(db)
    return await auth_service.logout_all(body.refresh_token)


@router.post("/delete/{user_id}")
async def delete(user_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Deletes a user."""
    auth_service = AuthService(db)
    return await auth_service.delete_user(user_id)



