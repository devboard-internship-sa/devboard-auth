from typing import Optional
import uuid
from datetime import datetime
from pydantic import BaseModel, EmailStr
from app.models import GlobalRole


class UserRegister(BaseModel):
    email: EmailStr
    password: str
    global_role: Optional[GlobalRole] = GlobalRole.STANDARD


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