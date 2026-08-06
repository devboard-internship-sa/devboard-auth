import asyncio
import sys

from app.config.database import AsyncSessionLocal
from app.config.logging import logger
from app.models import GlobalRole, User
from app.services.security_service import hash_text


async def main():
    try:
        email = sys.argv[1]
        password = sys.argv[2]

        async with AsyncSessionLocal() as db:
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
        logger.error("Usage: python scripts/create_superadmin.py <email> <password>")
    except Exception as e:
        logger.error(f"Error creating superadmin: {e}")


if __name__ == "__main__":
    asyncio.run(main())
