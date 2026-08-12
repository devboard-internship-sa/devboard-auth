from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    INTERNAL_SERVICE_SECRET: SecretStr = Field(..., min_length=32)

    DATABASE_URL: str = Field(..., min_length=1)
    DEVBOARD_EMAIL_URL: str = Field(..., min_length=1)
    DEVBOARD_ISSUE_TRACKER_URL: str = Field(..., min_length=1)

    JWT_SECRET_KEY: SecretStr = Field(..., min_length=32)

    ALGORITHM: str = Field(default="HS256")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=15, gt=0)
    REFRESH_TOKEN_EXPIRE_DAYS: int = Field(default=7, gt=0)
    SQL_ECHO: bool = Field(default=False)

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


try:
    settings = Settings()
except Exception as e:
    print(e)
    raise SystemExit(1)
