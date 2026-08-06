import uuid

from pydantic import BaseModel, EmailStr, Field

from app.models import GlobalRole


class UserRegister(BaseModel):
    email: EmailStr
    password: str = Field(..., min_lenght=8)


class UserLogin(BaseModel):
    email: EmailStr
    password: str


class UserResponse(BaseModel):
    id: uuid.UUID
    email: EmailStr
    global_role: GlobalRole

    class Config:
        from_attributes = True


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    user: UserResponse


class RefreshRequest(BaseModel):
    refresh_token: str
