from pathlib import Path
import os


BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SQLITE_URL = f"sqlite:///{(BASE_DIR / 'patchpilot.db').as_posix()}"

DATABASE_URL = os.getenv("DATABASE_URL", DEFAULT_SQLITE_URL)

CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000,https://praful224.github.io",
    ).split(",")
    if origin.strip()
]

KMS_KEY_ID = os.getenv("KMS_KEY_ID", "vault-transit/patchpilot-prod-ed25519-v3")
EPSS_TRIGGER_THRESHOLD = float(os.getenv("EPSS_TRIGGER_THRESHOLD", "0.50"))
FEED_SYNC_INTERVAL_SECONDS = int(os.getenv("FEED_SYNC_INTERVAL_SECONDS", "900"))
ENABLE_BACKGROUND_FEED_SYNC = (
    os.getenv("ENABLE_BACKGROUND_FEED_SYNC", "true").lower() == "true"
)
