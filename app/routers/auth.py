from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from jose import JWTError, jwt
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from app.config.database import get_db
from app.config.settings import settings
from app.models import RefreshToken, User
from app.schemas import RefreshRequest, TokenResponse, UserLogin, UserRegister
from app.security import create_access_token, create_refresh_token, hash_password, verify_password


router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
async def register(user: UserRegister, db: AsyncSession = Depends(get_db)) -> TokenResponse:
    """ Register a new user and return access and refresh tokens. """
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
    await db.flush()

    access_token = create_access_token(
        data={"sub": str(new_user.id), "email": new_user.email, "global_role": new_user.global_role.value}
    )

    refresh_token_str, expires_at, refresh_token_id = create_refresh_token(user_id=str(new_user.id))
    refresh_token = RefreshToken(
        id=refresh_token_id, 
        user_id=new_user.id,
        token=refresh_token_str,
        expires_at=expires_at
    )
    db.add(refresh_token)

    await db.commit()
    await db.refresh(new_user)
  
    return {
        "access_token": access_token, 
        "refresh_token": refresh_token_str, 
        "token_type": "bearer", 
        "user": new_user
    }


@router.post("/login", response_model=TokenResponse)
async def login(user: UserLogin, db: AsyncSession = Depends(get_db)) -> TokenResponse:
    """ Authenticate user credentials and return access and refresh tokens. """
    result = await db.execute(select(User).where(User.email == user.email))
    db_user = result.scalars().first()

    if not db_user or not verify_password(user.password, db_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    access_token = create_access_token(
        data={"sub": str(db_user.id), "email": db_user.email, "global_role": db_user.global_role.value}
    )

    refresh_token_str, expires_at, refresh_token_id = create_refresh_token(user_id=str(db_user.id))
    refresh_token = RefreshToken(
        id=refresh_token_id, 
        user_id=db_user.id,
        token=refresh_token_str,
        expires_at=expires_at
    )
    db.add(refresh_token)

    await db.commit()
  
    return {
        "access_token": access_token, 
        "refresh_token": refresh_token_str, 
        "token_type": "bearer", 
        "user": db_user
    }


@router.post("/refresh")
async def refresh_tokens(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    """ Validate an active refresh token and issue a new access token. """
    try:
        payload = jwt.decode(body.refresh_token, settings.JWT_SECRET_KEY, algorithms=[settings.ALGORITHM])
        
        if payload.get("type") != "refresh":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")
            
        user_id = payload.get("sub")
        
    except JWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired refresh token")

    now = datetime.now(timezone.utc)
    result = await db.execute(
        select(RefreshToken).where(
            RefreshToken.token == body.refresh_token,
            RefreshToken.is_revoked == False,
            RefreshToken.expires_at > now
        )
    )
    token_record = result.scalars().first()

    if not token_record:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token expired, revoked, or invalid")

    user_result = await db.execute(select(User).where(User.id == user_id))
    user = user_result.scalars().first()

    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User inactive or not found")

    new_access_token = create_access_token(
        data={"sub": str(user.id), "email": user.email, "global_role": user.global_role.value}
    )

    return {"access_token": new_access_token, "token_type": "bearer"}


@router.post("/logout")
async def logout(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    """ Revoke the provided refresh token to invalidate the user session. """
    result = await db.execute(select(RefreshToken).where(RefreshToken.token == body.refresh_token))
    token_record = result.scalars().first()
    
    if token_record:
        token_record.is_revoked = True
        await db.commit()
        
    return {"message": "Successfully logged out"}


@router.post("/logout/all")
async def logout_all(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    """ Revoke all active refresh tokens associated with the user account. """
    try:
        payload = jwt.decode(body.refresh_token, settings.JWT_SECRET_KEY, algorithms=[settings.ALGORITHM])
        
        if payload.get("type") != "refresh":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")
            
        user_id = payload.get("sub")
            
    except JWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired refresh token")

    now = datetime.now(timezone.utc)
    token_result = await db.execute(
        select(RefreshToken).where(
            RefreshToken.token == body.refresh_token,
            RefreshToken.is_revoked == False,
            RefreshToken.expires_at > now
        )
    )
    active_token = token_result.scalars().first()

    if not active_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, 
            detail="Invalid, expired, or revoked refresh token"
        )
    
    await db.execute(
        update(RefreshToken)
        .where(
            RefreshToken.user_id == user_id,
            RefreshToken.is_revoked == False,
        )
        .values(is_revoked=True)
    )
    
    await db.commit()

    return {"message": "Successfully logged out from all devices"}