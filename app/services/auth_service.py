import uuid
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from app.exceptions.auth_exceptions import (
    BadRequestException,
    ForbiddenException,
    NotFoundException,
    UnauthorizedException,
)
from app.models import GlobalRole, RefreshToken, User
from app.repositories.token_repositories import RefreshTokenRepository
from app.repositories.user_repository import UserRepository
from app.schemas.user import ChangePasswordRequest, UserCreate, UserLogin, UserRegister
from app.services.security_service import (
    create_access_token,
    create_refresh_token,
    decode_and_verify_token,
    hash_text,
    verify_password,
)


class AuthService:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.user_repo = UserRepository(db)
        self.token_repo = RefreshTokenRepository(db)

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
            "token_type": "bearer",
            "user": user,
        }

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
        return await self.issue_tokens_for_user(new_user)

    async def login_user(self, credentials: UserLogin) -> dict:
        db_user = await self.user_repo.get_by_email(credentials.email)
        if (
            not db_user
            or not verify_password(credentials.password, db_user.password_hash)
            or db_user.deleted_at is not None
        ):
            raise NotFoundException("Invalid email or password")

        if not db_user.is_active:
            raise ForbiddenException("User account is deactivated")

        return await self.issue_tokens_for_user(db_user)

    async def refresh_tokens(self, refresh_token_str: str) -> dict:
        payload = decode_and_verify_token(refresh_token_str, expected_type="refresh")
        user_id_str = payload["sub"]
        refresh_token_id = payload["jti"]

        now = datetime.now(timezone.utc)
        token_record = await self.token_repo.get_active_token(refresh_token_id, now)
        if not token_record:
            raise UnauthorizedException("Refresh token expired, revoked, or invalid")

        user = await self.user_repo.get_by_id(uuid.UUID(user_id_str))
        if not user or not user.is_active or user.deleted_at is not None:
            raise NotFoundException("User inactive or not found")

        new_access_token = create_access_token(
            data={
                "sub": str(user.id),
                "email": user.email,
                "global_role": user.global_role.value,
            }
        )
        return {"access_token": new_access_token, "token_type": "bearer"}

    async def logout(self, refresh_token_str: str) -> dict:
        payload = decode_and_verify_token(refresh_token_str, expected_type="refresh")
        refresh_token_id = payload["jti"]

        now = datetime.now(timezone.utc)
        token_record = await self.token_repo.get_active_token(refresh_token_id, now)
        if not token_record:
            raise UnauthorizedException("Refresh token expired, revoked, or invalid")

        token_record.is_revoked = True
        await self.db.commit()
        return {"message": "Successfully logged out", "user_id": payload["sub"]}

    async def logout_all(self, refresh_token_str: str) -> dict:
        payload = decode_and_verify_token(refresh_token_str, expected_type="refresh")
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
        )
        await self.user_repo.create(new_user)
        await self.db.commit()
        return {
            "message": "User account created successfully",
            "user_id": new_user.id,
        }

    async def delete_user(self, user_id: uuid.UUID, current_user: User) -> dict:
        if not (
            user_id == current_user.id
            or current_user.global_role == GlobalRole.SUPER_ADMIN
        ):
            raise ForbiddenException(
                "You do not have permission to perform this action"
            )

        user = await self.user_repo.get_by_id(user_id)
        if not user or user.email is None or not user.is_active:
            raise UnauthorizedException("User inactive or not found")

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

        if not user or not user.is_active or user.deleted_at is not None:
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
