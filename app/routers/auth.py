import uuid

from fastapi import APIRouter, Depends, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.config.database import get_db
from app.config.internal import verify_internal_service_key
from app.models import User
from app.schemas.token import (
    EmailValidationRequest,
    RefreshRequest,
    RefreshTokenResponse,
    TokenResponse,
)
from app.schemas.user import (
    ChangePasswordRequest,
    MessageResponse,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    PasswordResetResponse,
    UserCreate,
    UserLogin,
    UserRegister,
)
from app.services.auth_service import AuthService
from app.services.get_current_user_service import get_current_user

router = APIRouter(
    prefix="/api/auth",
    tags=["Authentication"],
    dependencies=[Depends(verify_internal_service_key)],
)


@router.post(
    "/register",
    response_model=MessageResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register(user: UserRegister, db: AsyncSession = Depends(get_db)):
    """Register a new user and sends a validation email."""
    auth_service = AuthService(db)
    return await auth_service.register_user(user)


@router.post("/login", response_model=TokenResponse)
async def login(user: UserLogin, db: AsyncSession = Depends(get_db)) -> TokenResponse:
    """Authenticate user credentials and return access and refresh tokens."""
    auth_service = AuthService(db)
    return await auth_service.login_user(user)


@router.post("/refresh", response_model=RefreshTokenResponse)
async def refresh_tokens(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    """Validate an active refresh token, revoke it, and issue new access & refresh tokens."""
    auth_service = AuthService(db)
    return await auth_service.refresh_tokens(body.refresh_token)


@router.post("/logout", response_model=MessageResponse)
async def logout(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    """Revoke the provided refresh token to invalidate the single user session."""
    auth_service = AuthService(db)
    return await auth_service.logout(body.refresh_token)


@router.post("/logout/all", response_model=MessageResponse)
async def logout_all(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    """Revoke all active refresh tokens associated with the user account."""
    auth_service = AuthService(db)
    return await auth_service.logout_all(body.refresh_token)


@router.post("/create", response_model=MessageResponse)
async def create_user(
    user: UserCreate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Superadmin creates a user."""
    auth_service = AuthService(db)
    return await auth_service.create_user(user, current_user)


@router.delete("/delete/{user_id}", response_model=MessageResponse)
async def delete(
    user_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Deletes a user and revokes all active sessions. Target user deleting their
    own account and Super Admin deleting any user."""
    auth_service = AuthService(db)
    return await auth_service.delete_user(
        user_id=user_id,
        current_user=current_user,
        is_internal_call=False,
    )


@router.post(
    "/password/change", status_code=status.HTTP_200_OK, response_model=MessageResponse
)
async def change_password(
    payload: ChangePasswordRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Changes the logged-in user's password and revokes all active sessions."""
    auth_service = AuthService(db)
    return await auth_service.change_password(payload, current_user)


@router.post(
    "/password/reset",
    status_code=status.HTTP_200_OK,
    response_model=PasswordResetResponse,
)
async def request_password_reset(
    payload: PasswordResetRequest,
    db: AsyncSession = Depends(get_db),
):
    """Initiate password reset process by generating a token and emailing the user."""
    auth_service = AuthService(db)
    return await auth_service.request_reset_password(payload)


@router.post(
    "/password/reset-confirm",
    status_code=status.HTTP_200_OK,
    response_model=PasswordResetResponse,
)
async def confirm_password_reset(
    payload: PasswordResetConfirmRequest,
    db: AsyncSession = Depends(get_db),
):
    """Verify reset token, update password, and revoke existing user sessions."""
    auth_service = AuthService(db)
    return await auth_service.confirm_password_reset(payload)


@router.post(
    "/email/validate",
    status_code=status.HTTP_200_OK,
    response_model=MessageResponse,
)
async def confirm_email_validation(
    payload: EmailValidationRequest,
    db: AsyncSession = Depends(get_db),
):
    """Verify email validation token and revoke existing user sessions."""
    auth_service = AuthService(db)
    return await auth_service.confirm_email_validation(payload)


@router.post(
    "/email/resend-validation",
    status_code=status.HTTP_200_OK,
    response_model=PasswordResetResponse,
)
async def resend_email_validation(
    payload: PasswordResetRequest,
    db: AsyncSession = Depends(get_db),
):
    """Resends a validation email to an unvalidated user account."""
    auth_service = AuthService(db)
    return await auth_service.resend_email_validation(payload)


@router.delete("/internal/rollback/{user_id}", response_model=MessageResponse)
async def rollback_user_registration(
    user_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
):
    """Internal route to clean up orphaned users if local Core DB registration fails."""
    auth_service = AuthService(db)
    return await auth_service.delete_user(
        user_id=user_id,
        is_internal_call=True,
    )
