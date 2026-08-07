import asyncio
import sys

from sqlalchemy import select

from app.config.database import AsyncSessionLocal
from app.config.logging import logger
from app.models import GlobalRole, User
from app.services.security_service import hash_text


async def main():
    try:
        email = sys.argv[1].strip()
        password = sys.argv[2].strip()

        if len(email) < 8 or "@" not in email:
            logger.error("Email must be at least 8 characters long and contain '@'.")
            return

        async with AsyncSessionLocal() as db:
            existing = await db.execute(select(User).where(User.email == email))
            if existing.scalars().first():
                logger.error(f"User with email '{email}' already exists.")
                return

            superadmin = User(
                email=email,
                password_hash=hash_text(password),
                global_role=GlobalRole.SUPER_ADMIN,
                is_active=True,
                is_validated=True,
            )
            db.add(superadmin)
            await db.commit()

        logger.info(f"Super Admin '{email}' created successfully!")

    except IndexError:
        logger.error(
            "Usage: python -m app.scripts.create_superadmin <email> <password>"
        )
    except Exception as e:
        logger.error(f"Error creating superadmin: {e}")


if __name__ == "__main__":
    asyncio.run(main())
