import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from jose import JWTError, jwt
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config.database import get_db
from app.config.settings import settings
from app.models import GlobalRole, RefreshToken, User
from app.schemas import RefreshRequest, TokenResponse, UserLogin, UserRegister
from app.security import (
    create_access_token,
    create_refresh_token,
    hash_text,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


async def issue_tokens_for_user(user: User, db: AsyncSession) -> dict:
    """Helper to generate access & refresh tokens and persist the refresh token."""
    access_token = create_access_token(
        data={
            "sub": str(user.id),
            "email": user.email,
            "global_role": user.global_role.value,
        }
    )

    refresh_token_str, expires_at, refresh_token_id = create_refresh_token(
        user_id=str(user.id)
    )
    refresh_token = RefreshToken(
        id=refresh_token_id,
        user_id=user.id,
        expires_at=expires_at,
    )
    db.add(refresh_token)
    await db.commit()
    await db.refresh(user)

    return {
        "access_token": access_token,
        "refresh_token": refresh_token_str,
        "token_type": "bearer",
        "user": user,
    }


def verify_and_decode_refresh_token(token_str: str) -> str:
    """Decodes JWT, verifies it is a refresh token, and safely extracts user UUID."""
    try:
        payload = jwt.decode(
            token_str,
            settings.JWT_SECRET_KEY.get_secret_value(),
            algorithms=[settings.ALGORITHM],
        )
        if payload.get("type") != "refresh":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token type",
            )

        user_id_str = payload.get("sub")
        if not user_id_str:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token subject missing",
            )

        uuid.UUID(user_id_str)
        return user_id_str, payload.get("jti")

    except (JWTError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )


@router.post(
    "/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED
)
async def register(
    user: UserRegister, db: AsyncSession = Depends(get_db)
) -> TokenResponse:
    """Register a new user and return access and refresh tokens."""
    result = await db.execute(select(User).where(User.email == user.email))
    if result.scalars().first():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User with this email already exists",
        )

    new_user = User(
        email=user.email,
        password_hash=hash_text(user.password),
        global_role=GlobalRole.STANDARD,
        is_active=True,
    )
    db.add(new_user)
    await db.flush()

    return await issue_tokens_for_user(new_user, db)


@router.post("/login", response_model=TokenResponse)
async def login(user: UserLogin, db: AsyncSession = Depends(get_db)) -> TokenResponse:
    """Authenticate user credentials and return access and refresh tokens."""
    result = await db.execute(select(User).where(User.email == user.email))
    db_user = result.scalars().first()

    if not db_user or not verify_password(user.password, db_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not db_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is deactivated",
        )

    return await issue_tokens_for_user(db_user, db)


@router.post("/refresh")
async def refresh_tokens(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    """Validate an active refresh token and issue a new access token."""
    user_id_str, refresh_token_id = verify_and_decode_refresh_token(body.refresh_token)

    now = datetime.now(timezone.utc)
    result = await db.execute(
        select(RefreshToken).where(
            RefreshToken.id == refresh_token_id,
            RefreshToken.is_revoked == False,
            RefreshToken.expires_at > now,
        )
    )
    token_record = result.scalars().first()

    if not token_record:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token expired, revoked, or invalid",
        )

    user_result = await db.execute(
        select(User).where(User.id == uuid.UUID(user_id_str))
    )
    user = user_result.scalars().first()

    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User inactive or not found",
        )

    new_access_token = create_access_token(
        data={
            "sub": str(user.id),
            "email": user.email,
            "global_role": user.global_role.value,
        }
    )

    return {"access_token": new_access_token, "token_type": "bearer"}


@router.post("/logout")
async def logout(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    """Revoke the provided refresh token to invalidate the single user session."""
    _, refresh_token_id = verify_and_decode_refresh_token(body.refresh_token)

    now = datetime.now(timezone.utc)
    result = await db.execute(
        select(RefreshToken).where(
            RefreshToken.id == refresh_token_id,
            RefreshToken.is_revoked == False,
            RefreshToken.expires_at > now,
        )
    )
    token_record = result.scalars().first()

    if not token_record:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or already revoked refresh token",
        )

    token_record.is_revoked = True
    await db.commit()

    return {"message": "Successfully logged out"}


@router.post("/logout/all")
async def logout_all(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    """Revoke all active refresh tokens associated with the user account."""
    user_id_str, refresh_token_id = verify_and_decode_refresh_token(body.refresh_token)

    now = datetime.now(timezone.utc)
    token_result = await db.execute(
        select(RefreshToken).where(
            RefreshToken.id == refresh_token_id,
            RefreshToken.is_revoked == False,
            RefreshToken.expires_at > now,
        )
    )
    active_token = token_result.scalars().first()

    if not active_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or revoked refresh token",
        )

    await db.execute(
        update(RefreshToken)
        .where(
            RefreshToken.user_id == uuid.UUID(user_id_str),
            RefreshToken.is_revoked == False,
        )
        .values(is_revoked=True)
    )

    await db.commit()

    return {"message": "Successfully logged out from all devices"}
