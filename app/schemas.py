import uuid
from datetime import datetime
from pydantic import BaseModel, EmailStr
from app.models import GlobalRole


class UserRegister(BaseModel):
    email: EmailStr
    password: str
    global_role: GlobalRole = GlobalRole.STANDARD


class UserLogin(BaseModel):
    email: EmailStr
    password: str
    

class UserResponse(BaseModel):
    id: uuid.UUID
    email: EmailStr
    global_role: GlobalRole
    is_active: bool
    is_validated: bool
    created_at: datetime

    class Config:
        from_attributes = True


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse