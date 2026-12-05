from pathlib import Path
from typing import Optional
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field

class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )

    APP_ENV: str = "development"
    LOG_LEVEL: str = "INFO"

    # Base workspace directory
    BASE_DIR: Path = Path(__file__).resolve().parent.parent

    # Database Engine: 'sqlite' or 'postgres'
    DB_ENGINE: str = "sqlite"

    # Data paths (auto-resolved relative to BASE_DIR if relative paths given)
    INCIDENT_DB_PATH: Path = Field(default=Path("demo_data/ecommerce.db"))
    INCIDENT_LOG_PATH: Path = Field(default=Path("demo_data/service_logs.log"))

    # PostgreSQL Connection Settings
    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432
    POSTGRES_USER: str = "postgres"
    POSTGRES_PASSWORD: str = "postgres"
    POSTGRES_DB: str = "ecommerce_prod"

    # Provider Keys
    ANTHROPIC_API_KEY: Optional[str] = None
    OPENAI_API_KEY: Optional[str] = None
    GEMINI_API_KEY: Optional[str] = None

    # MCP Network / Process Settings
    MCP_SERVER_NAME: str = "IncidentOps-Diagnostics"
    MCP_SERVER_HOST: str = "127.0.0.1"
    MCP_SERVER_PORT: int = 8000

    def get_db_path(self) -> Path:
        if self.INCIDENT_DB_PATH.is_absolute():
            return self.INCIDENT_DB_PATH
        return self.BASE_DIR / self.INCIDENT_DB_PATH

    def get_log_path(self) -> Path:
        if self.INCIDENT_LOG_PATH.is_absolute():
            return self.INCIDENT_LOG_PATH
        return self.BASE_DIR / self.INCIDENT_LOG_PATH

settings = Settings()