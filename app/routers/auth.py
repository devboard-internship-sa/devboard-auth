from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.models import User
from app.schemas import TokenResponse, UserRegister
from app.security import create_access_token, hash_password

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
async def register(user: UserRegister, db: AsyncSession = Depends(get_db)) -> dict:
    result = await db.execute(select(User).where(User.email == user.email))
    if result.scalars().first():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User with this email already exists"
        )

    new_user = User(
        email=user.email,
        password_hash=hash_password(user.password),
        global_role=user.global_role
    )
    db.add(new_user)

    access_token = create_access_token(
        data={"sub": str(new_user.id), "email": new_user.email, "global_role": new_user.global_role.value}
    )

    await db.commit()
    await db.refresh(new_user)
  
    return {"access_token": access_token, "token_type": "bearer", "user": new_user}