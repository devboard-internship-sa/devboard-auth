import uuid

from pydantic import BaseModel, EmailStr, Field

from app.models import GlobalRole


class UserRegister(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8)


class UserLogin(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8)


class UserResponse(BaseModel):
    id: uuid.UUID
    email: EmailStr
    global_role: GlobalRole

    class Config:
        from_attributes = True
