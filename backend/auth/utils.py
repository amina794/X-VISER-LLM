import hashlib
import json
import os
from datetime import datetime, timedelta
from typing import Optional
from pathlib import Path
from jose import jwt
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config import SECRET_KEY, ALGORITHM, ACCESS_TOKEN_EXPIRE_MINUTES, USERS_FILE

USERS = {}

def hash_password(password: str) -> str:
    """Simple SHA256 hashing (avoid bcrypt issues)"""
    return hashlib.sha256(password.encode()).hexdigest()

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify password"""
    return hash_password(plain_password) == hashed_password

def load_users():
    global USERS
    if os.path.exists(USERS_FILE):
        with open(USERS_FILE, 'r') as f:
            USERS = json.load(f)
    else:
        USERS = {}
        save_users()

def save_users():
    os.makedirs(os.path.dirname(USERS_FILE), exist_ok=True)
    with open(USERS_FILE, 'w') as f:
        json.dump(USERS, f, indent=2)

load_users()

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def verify_token(token: str) -> Optional[dict]:
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except:
        return None

def get_user_by_email(email: str) -> Optional[dict]:
    return USERS.get(email)

def create_user(fullName: str, email: str, password: str) -> dict:
    user = {
        "fullName": fullName,
        "email": email,
        "password": hash_password(password),
        "role": "developer",
        "createdAt": datetime.now().isoformat(),
        "scans": []
    }
    USERS[email] = user
    save_users()
    return user