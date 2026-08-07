import uuid
from datetime import datetime
from typing import Generic, Type, TypeVar

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

# Generic Type Variable bound to SQLAlchemy model
TokenModelType = TypeVar("TokenModelType")


class BaseTokenRepository(Generic[TokenModelType]):
    def __init__(self, model: Type[TokenModelType], db: AsyncSession):
        self.model = model
        self.db = db

    async def create(self, token: TokenModelType) -> TokenModelType:
        self.db.add(token)
        return token

    async def get_active_token(
        self, token_id: str | uuid.UUID, current_time: datetime
    ) -> TokenModelType | None:
        if isinstance(token_id, str):
            token_id = uuid.UUID(token_id)

        result = await self.db.execute(
            select(self.model).where(
                self.model.id == token_id,
                self.model.is_revoked==False,
                self.model.expires_at > current_time,
            )
        )
        return result.scalars().first()

    async def revoke_all_for_user(self, user_id: uuid.UUID) -> None:
        await self.db.execute(
            update(self.model)
            .where(
                self.model.user_id == user_id,
                self.model.is_revoked==False,
            )
            .values(is_revoked=True)
        )
