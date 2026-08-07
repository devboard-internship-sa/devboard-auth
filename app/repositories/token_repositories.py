from sqlalchemy.ext.asyncio import AsyncSession

from app.models.tokens import EmailValidationToken, PasswordResetToken, RefreshToken
from app.repositories.base_token_repository import BaseTokenRepository


class RefreshTokenRepository(BaseTokenRepository[RefreshToken]):
    def __init__(self, db: AsyncSession):
        super().__init__(model=RefreshToken, db=db)


class EmailValidationTokenRepository(BaseTokenRepository[EmailValidationToken]):
    def __init__(self, db: AsyncSession):
        super().__init__(model=EmailValidationToken, db=db)


class PasswordResetTokenRepository(BaseTokenRepository[PasswordResetToken]):
    def __init__(self, db: AsyncSession):
        super().__init__(model=PasswordResetToken, db=db)
