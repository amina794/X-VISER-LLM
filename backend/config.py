import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent

SECRET_KEY = "x-viser-secret-key-2024"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 1440

UPLOAD_DIR = BASE_DIR / "uploads"
MAX_UPLOAD_SIZE = 100 * 1024 * 1024

DATA_DIR = BASE_DIR / "data"
USERS_FILE = DATA_DIR / "users.json"

CORS_ORIGINS = ["*"]

SCAN_MODES = {
    "fast": {"ast": True, "pdg": False, "features": False},
    "standard": {"ast": True, "pdg": True, "features": False},
    "deep": {"ast": True, "pdg": True, "features": True},
}

ALLOWED_EXTENSIONS = {".c", ".cpp", ".h", ".hpp", ".zip"}

os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(DATA_DIR, exist_ok=True)