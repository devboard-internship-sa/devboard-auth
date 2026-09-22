from enum import StrEnum

from pydantic import BaseModel

from app.schemas.user import UserResponse


class TokenTypeEnum(StrEnum):
    ACCESS = "access"
    REFRESH = "refresh"
    PASSWORD_RESET = "password_reset"
    EMAIL_VALIDATION = "email_validation"
    BEARER = "bearer"


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = TokenTypeEnum.BEARER
    user: UserResponse


class RefreshRequest(BaseModel):
    refresh_token: str


class RefreshTokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = TokenTypeEnum.BEARER


class EmailValidationRequest(BaseModel):
    token: str
