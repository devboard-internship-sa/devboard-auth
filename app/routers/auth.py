import uuid

from fastapi import APIRouter, Depends, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.config.database import get_db
from app.models import User
from app.schemas.token import RefreshRequest, TokenResponse
from app.schemas.user import ChangePasswordRequest, UserCreate, UserLogin, UserRegister
from app.services.auth_service import AuthService
from app.services.get_current_user_service import get_current_user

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


@router.post("/create")
async def create_user(
    user: UserCreate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Superadmin creates a user."""
    auth_service = AuthService(db)
    return await auth_service.create_user(user, current_user)


@router.post("/delete/{user_id}")
async def delete(
    user_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Deletes a user and revokes all active sessions. Target user deleting their
    own account and Super Admin deleting any user."""
    auth_service = AuthService(db)
    return await auth_service.delete_user(user_id, current_user)


@router.post("/password/change", status_code=status.HTTP_200_OK)
async def change_password(
    payload: ChangePasswordRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Changes the logged-in user's password and revokes all active sessions."""
    auth_service = AuthService(db)
    return await auth_service.change_password(payload, current_user)
