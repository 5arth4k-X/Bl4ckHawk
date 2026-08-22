"""
Centralized configuration. All values are read from environment variables
(populated via .env in development, or real env vars in Docker/production).
"""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    APP_ENV: str = "development"
    SECRET_KEY: str = "change-me"
    CORS_ORIGINS: str = "http://localhost:5173"

    DATABASE_URL: str = "postgresql+psycopg2://bl4ckhawk:bl4ckhawk@localhost:5432/bl4ckhawk"

    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"

    # External threat-intel API keys. All optional — if a key is blank,
    # the corresponding service module is skipped rather than erroring out
    # the whole enrichment pipeline. This is what "graceful degradation"
    # means throughout the services/ package.
    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    ALIENVAULT_OTX_API_KEY: str = ""
    SHODAN_API_KEY: str = ""
    IPINFO_API_KEY: str = ""
    NVD_API_KEY: str = ""
    MALWAREBAZAAR_API_KEY: str = ""

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


settings = Settings()
