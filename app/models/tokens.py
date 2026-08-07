from app.models.base_token import BaseToken


class RefreshToken(BaseToken):
    __tablename__ = "refresh_tokens"


class EmailValidationToken(BaseToken):
    __tablename__ = "email_validation_tokens"


class PasswordResetToken(BaseToken):
    __tablename__ = "password_reset_tokens"
