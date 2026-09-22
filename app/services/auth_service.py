import uuid
from datetime import datetime, timezone

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.config.logging import logger
from app.config.settings import settings
from app.exceptions.auth_exceptions import (
    BadRequestException,
    ForbiddenException,
    NotFoundException,
    UnauthorizedException,
)
from app.models import (
    EmailValidationToken,
    GlobalRole,
    PasswordResetToken,
    RefreshToken,
    User,
)
from app.repositories.token_repositories import (
    EmailValidationTokenRepository,
    PasswordResetTokenRepository,
    RefreshTokenRepository,
)
from app.repositories.user_repository import UserRepository
from app.schemas.token import EmailValidationRequest, TokenTypeEnum
from app.schemas.user import (
    ChangePasswordRequest,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    UserCreate,
    UserLogin,
    UserRegister,
)
from app.services.security_service import (
    create_access_token,
    create_email_validation_token,
    create_refresh_token,
    create_reset_password_token,
    decode_and_verify_token,
    hash_text,
    verify_password,
)


class AuthService:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.user_repo = UserRepository(db)
        self.token_repo = RefreshTokenRepository(db)
        self.password_reset_repo = PasswordResetTokenRepository(db)
        self.email_validation_repo = EmailValidationTokenRepository(db)

    async def _dispatch_email(self, endpoint: str, payload: dict) -> None:
        """Helper to send email via Email microservice. Raises on failure."""
        headers = {
            "X-Internal-Service-Key": settings.INTERNAL_SERVICE_SECRET.get_secret_value(),
        }
        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    f"{settings.DEVBOARD_EMAIL_URL}{endpoint}",
                    json=payload,
                    headers=headers,
                    timeout=5.0,
                )
                response.raise_for_status()
        except Exception as e:
            logger.error("Failed to dispatch email to %s: %s", endpoint, e)
            raise BadRequestException(
                "Failed to send verification/reset email. Please try again."
            )

    async def issue_tokens_for_user(self, user: User) -> dict:
        access_token = create_access_token(
            user_id=str(user.id),
            email=user.email,
            role=user.global_role.value,
        )
        refresh_token_str, expires_at, refresh_token_id = create_refresh_token(
            user_id=str(user.id)
        )
        refresh_token = RefreshToken(
            id=refresh_token_id,
            user_id=user.id,
            expires_at=expires_at,
        )
        await self.token_repo.create(refresh_token)
        await self.db.commit()
        await self.db.refresh(user)
        return {
            "access_token": access_token,
            "refresh_token": refresh_token_str,
            "token_type": TokenTypeEnum.BEARER,
            "user": user,
        }

    async def issue_email_validation_for_user(self, user: User) -> str:
        email_validation_token, expires_at, email_validation_token_id = (
            create_email_validation_token(user_id=str(user.id), email=user.email)
        )

        email_validation_token_record = EmailValidationToken(
            id=email_validation_token_id,
            user_id=user.id,
            expires_at=expires_at,
        )

        await self.email_validation_repo.create(email_validation_token_record)
        await self.db.commit()

        return email_validation_token

    async def send_email_validation_email(self, email: str, token: str):
        await self._dispatch_email(
            "/api/email/validate", {"email": email, "token": token}
        )

    async def register_user(self, user_data: UserRegister) -> dict:
        existing_user = await self.user_repo.get_by_email(user_data.email)
        if existing_user:
            raise BadRequestException("User with this email already exists")

        new_user = User(
            email=user_data.email,
            password_hash=hash_text(user_data.password),
            global_role=GlobalRole.STANDARD,
            is_active=True,
        )
        await self.user_repo.create(new_user)

        try:
            email_validation_token = await self.issue_email_validation_for_user(
                new_user
            )
            await self.send_email_validation_email(
                new_user.email, email_validation_token
            )
            await self.db.commit()
        except Exception:
            await self.db.rollback()
            raise

        return {
            "message": "User registered successfully. A validation link has been sent to your email.",
            "user_id": new_user.id,
        }

    async def login_user(self, credentials: UserLogin) -> dict:
        db_user = await self.user_repo.get_by_email(credentials.email)
        if (
            not db_user
            or not verify_password(credentials.password, db_user.password_hash)
            or db_user.deleted_at is not None
        ):
            raise UnauthorizedException("Invalid email or password")

        if not db_user.is_active or not db_user.is_validated:
            raise ForbiddenException("User account is deactivated or invalidated")

        return await self.issue_tokens_for_user(db_user)

    async def refresh_tokens(self, refresh_token_str: str) -> dict:
        """
        Marks the used token record as revoked. Generates a new refresh token and a new
        access token.
        """
        payload = decode_and_verify_token(
            refresh_token_str, expected_type=TokenTypeEnum.REFRESH
        )
        user_id_str = payload["sub"]
        refresh_token_id = payload["jti"]
        now = datetime.now(timezone.utc)

        token_record = await self.token_repo.get_active_token(refresh_token_id, now)
        if not token_record:
            raise UnauthorizedException("Refresh token expired, revoked, or invalid")

        user = await self.user_repo.get_by_id(uuid.UUID(user_id_str))
        if (
            not user
            or not user.is_active
            or not user.is_validated
            or user.deleted_at is not None
        ):
            raise NotFoundException("User inactive or not found")

        # Revoke the old refresh token and issue a new access token
        token_record.is_revoked = True

        new_access_token = create_access_token(
            user_id=str(user.id),
            email=user.email,
            role=user.global_role.value,
        )

        # Rotate: Issue and persist a new refresh token
        new_refresh_token_str, expires_at, new_refresh_token_id = create_refresh_token(
            user_id=str(user.id)
        )
        new_refresh_token_record = RefreshToken(
            id=new_refresh_token_id,
            user_id=user.id,
            expires_at=expires_at,
        )
        await self.token_repo.create(new_refresh_token_record)
        await self.db.commit()

        return {
            "access_token": new_access_token,
            "refresh_token": new_refresh_token_str,
            "token_type": TokenTypeEnum.BEARER,
        }

    async def logout(self, refresh_token_str: str) -> dict:
        payload = decode_and_verify_token(
            refresh_token_str, expected_type=TokenTypeEnum.REFRESH
        )
        refresh_token_id = payload["jti"]

        now = datetime.now(timezone.utc)
        token_record = await self.token_repo.get_active_token(refresh_token_id, now)
        if not token_record:
            raise UnauthorizedException("Refresh token expired, revoked, or invalid")

        token_record.is_revoked = True
        await self.db.commit()
        return {"message": "Successfully logged out", "user_id": payload["sub"]}

    async def logout_all(self, refresh_token_str: str) -> dict:
        payload = decode_and_verify_token(
            refresh_token_str, expected_type=TokenTypeEnum.REFRESH
        )
        user_id_str = payload["sub"]
        refresh_token_id = payload["jti"]
        now = datetime.now(timezone.utc)

        active_token = await self.token_repo.get_active_token(refresh_token_id, now)
        if not active_token:
            raise UnauthorizedException("Refresh token expired, revoked, or invalid")

        await self.token_repo.revoke_all_for_user(uuid.UUID(user_id_str))
        await self.db.commit()
        return {
            "message": "Successfully logged out from all devices",
            "user_id": user_id_str,
        }

    async def create_user(self, user_data: UserCreate, current_user: User) -> dict:
        if current_user.global_role != GlobalRole.SUPER_ADMIN:
            raise ForbiddenException(
                "You do not have permission to perform this action"
            )

        existing_user = await self.user_repo.get_by_email(user_data.email)
        if existing_user:
            raise BadRequestException("User with this email already exists")

        new_user = User(
            email=user_data.email,
            password_hash=hash_text(user_data.password),
            global_role=user_data.global_role,
            is_active=True,
            is_validated=True,
        )
        await self.user_repo.create(new_user)
        await self.db.commit()
        return {
            "message": "User account created successfully",
            "user_id": new_user.id,
        }

    async def delete_user(
        self,
        user_id: uuid.UUID,
        current_user: User | None = None,
        is_internal_call: bool = False,
    ) -> dict:
        if not is_internal_call:
            if not current_user:
                raise UnauthorizedException("Authentication required")

            is_self = user_id == current_user.id
            is_superadmin = current_user.global_role == GlobalRole.SUPER_ADMIN

            if not (is_self or is_superadmin):
                raise ForbiddenException(
                    "You do not have permission to perform this action"
                )

        user = await self.user_repo.get_by_id(user_id)
        if not user or user.email is None or not user.is_active:
            raise NotFoundException("User inactive or not found")

        user.deleted_at = datetime.now(timezone.utc)
        user.email = None
        user.is_active = False

        await self.token_repo.revoke_all_for_user(user_id)
        await self.db.commit()
        return {
            "message": "User account deleted successfully",
            "user_id": user_id,
        }

    async def change_password(
        self, payload: ChangePasswordRequest, current_user: User
    ) -> dict:
        user = await self.user_repo.get_by_id(current_user.id)

        if (
            not user
            or not user.is_active
            or not user.is_validated
            or user.deleted_at is not None
        ):
            raise NotFoundException("User inactive or not found")

        if not verify_password(payload.current_password, user.password_hash):
            raise UnauthorizedException("Incorrect current password")

        user.password_hash = hash_text(payload.new_password)
        await self.token_repo.revoke_all_for_user(user.id)
        await self.db.commit()

        return {
            "message": "Password successfully changed. Please log in again.",
            "user_id": user.id,
        }

    async def request_reset_password(self, body: PasswordResetRequest) -> dict:
        generic_response = {
            "message": "If an account exists with that email, a reset link has been sent."
        }

        user = await self.user_repo.get_by_email(body.email)

        if (
            not user
            or not user.is_active
            or not user.is_validated
            or user.deleted_at is not None
        ):
            logger.warning("User inactive or not found")
            return generic_response

        await self.password_reset_repo.revoke_all_for_user(user.id)

        reset_token, expires_at, reset_token_id = create_reset_password_token(
            user_id=str(user.id), email=user.email
        )

        reset_token_record = PasswordResetToken(
            id=reset_token_id,
            user_id=user.id,
            expires_at=expires_at,
        )

        await self.password_reset_repo.create(reset_token_record)
        await self.db.commit()

        try:
            await self._dispatch_email(
                "/api/email/password/reset",
                {"email": user.email, "token": reset_token},
            )
        except Exception:
            # Revoke token on failed dispatch to prevent unusable orphan tokens
            await self.password_reset_repo.revoke_all_for_user(user.id)
            await self.db.commit()
            raise

        return generic_response

    async def confirm_password_reset(self, body: PasswordResetConfirmRequest) -> dict:
        payload = decode_and_verify_token(
            body.token, expected_type=TokenTypeEnum.PASSWORD_RESET
        )

        now = datetime.now(timezone.utc)
        token_record = await self.password_reset_repo.get_active_token(
            payload["jti"], now
        )
        if not token_record:
            raise UnauthorizedException("Invalid or previously used reset token")

        user = await self.user_repo.get_by_id(uuid.UUID(payload["sub"]))
        if (
            not user
            or not user.is_active
            or not user.is_validated
            or user.deleted_at is not None
        ):
            raise NotFoundException("User inactive or not found")

        user.password_hash = hash_text(body.new_password)
        token_record.is_revoked = True
        await self.token_repo.revoke_all_for_user(user.id)
        await self.db.commit()

        return {"message": "Password updated successfully. Please log in."}

    async def confirm_email_validation(self, body: EmailValidationRequest) -> dict:
        payload = decode_and_verify_token(
            body.token, expected_type=TokenTypeEnum.EMAIL_VALIDATION
        )

        now = datetime.now(timezone.utc)
        token_record = await self.email_validation_repo.get_active_token(
            payload["jti"], now
        )
        if not token_record:
            raise UnauthorizedException("Invalid or previously used validation token.")

        user = await self.user_repo.get_by_id(uuid.UUID(payload["sub"]))
        if not user or not user.is_active or user.deleted_at is not None:
            raise NotFoundException("User inactive or not found")

        user.is_validated = True
        token_record.is_revoked = True
        await self.token_repo.revoke_all_for_user(user.id)
        await self.db.commit()

        return {
            "message": "Email validated successfully. Please log in.",
            "user_id": user.id,
        }

    async def resend_email_validation(self, body: PasswordResetRequest) -> dict:
        generic_response = {
            "message": "If an account exists with that email, a validation link has been sent."
        }

        user = await self.user_repo.get_by_email(body.email)

        if not user or not user.is_active or user.deleted_at is not None:
            logger.warning("User inactive or not found")
            return generic_response

        if user.is_validated:
            logger.warning("User email already validated")
            return generic_response

        await self.email_validation_repo.revoke_all_for_user(user.id)

        email_validation_token = await self.issue_email_validation_for_user(user)

        await self.send_email_validation_email(user.email, email_validation_token)

        return generic_response
