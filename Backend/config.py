import os
import secrets


class Config:
    """Application configuration loaded from environment variables with safe local defaults."""

    SECRET_KEY = os.getenv("SECRET_KEY") or os.getenv("FLASK_SECRET_KEY") or secrets.token_hex(32)
    DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
    DB_HOST = os.getenv("DB_HOST", "").strip()
    DB_PORT = os.getenv("DB_PORT", "5432").strip()
    DB_NAME = os.getenv("DB_NAME", "postgres").strip()
    DB_USER = os.getenv("DB_USER", "").strip()
    DB_PASSWORD = os.getenv("DB_PASSWORD", "").strip()
    DB_SSLMODE = os.getenv("DB_SSLMODE", "prefer").strip()

    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    SQLITE_PATH = os.getenv("SQLITE_PATH", os.path.join(BASE_DIR, "aadhaar_shield.db"))

    SEED_DEMO_DATA = os.getenv("SEED_DEMO_DATA", "true").lower() in ("1", "true", "yes")
    GEO_TIMEOUT_SECONDS = float(os.getenv("GEO_TIMEOUT_SECONDS", "2.5"))
    ENABLE_EXTERNAL_GEOCODE = os.getenv("ENABLE_EXTERNAL_GEOCODE", "true").lower() in ("1", "true", "yes")

    @classmethod
    def use_postgres(cls) -> bool:
        return bool(cls.DATABASE_URL or (cls.DB_HOST and cls.DB_USER))
