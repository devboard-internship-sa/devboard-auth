import uuid
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from app.exceptions.auth_exceptions import (
    InvalidCredentialsException,
    TokenExpiredOrRevokedException,
    UserAlreadyExistsException,
    UserDeactivatedException,
    UserNotFoundOrInactiveException,
)
from app.models import GlobalRole, RefreshToken, User
from app.repositories.token_repository import RefreshTokenRepository
from app.repositories.user_repository import UserRepository
from app.schemas.user import UserLogin, UserRegister
from app.services.security_service import (
    create_access_token,
    create_refresh_token,
    hash_text,
    verify_and_decode_refresh_token,
    verify_password,
)


class AuthService:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.user_repo = UserRepository(db)
        self.token_repo = RefreshTokenRepository(db)

    async def issue_tokens_for_user(self, user: User) -> dict:
        access_token = create_access_token(
            data={
                "sub": str(user.id),
                "email": user.email,
                "global_role": user.global_role.value,
            }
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
            raise UserAlreadyExistsException()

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
        if not db_user or not verify_password(
            credentials.password, db_user.password_hash
        ) or db_user.deleted_at is not None:
            raise InvalidCredentialsException()

        if not db_user.is_active:
            raise UserDeactivatedException()

        return await self.issue_tokens_for_user(db_user)

    async def refresh_tokens(self, refresh_token_str: str) -> dict:
        user_id_str, refresh_token_id = verify_and_decode_refresh_token(
            refresh_token_str
        )
        now = datetime.now(timezone.utc)

        token_record = await self.token_repo.get_active_token(refresh_token_id, now)
        if not token_record:
            raise TokenExpiredOrRevokedException()

        user = await self.user_repo.get_by_id(uuid.UUID(user_id_str))
        if not user or not user.is_active or user.deleted_at is not None:
            raise UserNotFoundOrInactiveException()

        new_access_token = create_access_token(
            data={
                "sub": str(user.id),
                "email": user.email,
                "global_role": user.global_role.value,
            }
        )
        return {"access_token": new_access_token, "token_type": "bearer"}

    async def logout(self, refresh_token_str: str) -> dict:
        _, refresh_token_id = verify_and_decode_refresh_token(refresh_token_str)
        now = datetime.now(timezone.utc)

        token_record = await self.token_repo.get_active_token(refresh_token_id, now)
        if not token_record:
            raise TokenExpiredOrRevokedException()

        token_record.is_revoked = True
        await self.db.commit()
        return {"message": "Successfully logged out"}

    async def logout_all(self, refresh_token_str: str) -> dict:
        user_id_str, refresh_token_id = verify_and_decode_refresh_token(
            refresh_token_str
        )
        now = datetime.now(timezone.utc)

        active_token = await self.token_repo.get_active_token(refresh_token_id, now)
        if not active_token:
            raise TokenExpiredOrRevokedException()

        await self.token_repo.revoke_all_for_user(uuid.UUID(user_id_str))
        await self.db.commit()
        return {"message": "Successfully logged out from all devices"}

    async def delete_user(self, user_id: str) -> dict:
        user = await self.user_repo.get_by_id(user_id)
        if not user:
            raise UserNotFoundOrInactiveException()

        user.deleted_at = datetime.now(timezone.utc)
        user.email = None

        await self.token_repo.revoke_all_for_user(user_id)
        await self.db.commit()
        return {"message": "User account deleted successfully"}

    