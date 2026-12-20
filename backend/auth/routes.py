"""
Authentication Routes
"""
from fastapi import APIRouter, HTTPException, status, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from .models import RegisterRequest, LoginRequest, UserResponse, TokenResponse
from .utils import (
    create_user, get_user_by_email, verify_password,
    create_access_token, verify_token, load_users
)
from typing import Optional

router = APIRouter(prefix="/api/auth", tags=["Authentication"])

security = HTTPBearer()

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """Dependency to get current user from token"""
    token = credentials.credentials
    payload = verify_token(token)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    email = payload.get("sub")
    user = get_user_by_email(email)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found"
        )
    
    return user

@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(request: RegisterRequest):
    """
    Register a new user account
    
    - **fullName**: Full name (min 3 chars, letters only)
    - **email**: Valid email address
    - **password**: Min 8 chars with uppercase, lowercase, number
    """
    if get_user_by_email(request.email):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already registered. Please use a different email."
        )
    
    user = create_user(
        fullName=request.fullName,
        email=request.email,
        password=request.password
    )
    
    return {
        "message": "Account created successfully! You can now login.",
        "user": {
            "fullName": user["fullName"],
            "email": user["email"]
        }
    }

@router.post("/login", response_model=TokenResponse)
async def login(request: LoginRequest):
    """
    Login to your account
    
    - **email**: Registered email address
    - **password**: Your password
    
    Returns JWT access token valid for 24 hours
    """
    user = get_user_by_email(request.email)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password"
        )
    
    if not verify_password(request.password, user["password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password"
        )
    
    access_token = create_access_token(
        data={"sub": user["email"], "fullName": user["fullName"], "role": user["role"]}
    )
    
    return TokenResponse(
        access_token=access_token,
        user=UserResponse(
            fullName=user["fullName"],
            email=user["email"],
            role=user["role"],
            createdAt=user.get("createdAt", ""),
            organization=user.get("organization", "")
        )
    )

@router.get("/me", response_model=UserResponse)
async def get_profile(current_user: dict = Depends(get_current_user)):
    """
    Get current user profile
    
    Requires valid JWT token in Authorization header
    """
    return UserResponse(
        fullName=current_user["fullName"],
        email=current_user["email"],
        role=current_user["role"],
        createdAt=current_user.get("createdAt", ""),
        organization=current_user.get("organization", "")
    )

# ===== Profile & Settings endpoints =====
from . import utils as auth_utils
from pydantic import BaseModel as _SettingsBase


class ProfileUpdateRequest(_SettingsBase):
    fullName: str
    organization: str = ""


class ChangePasswordRequest(_SettingsBase):
    currentPassword: str
    newPassword: str


class DeleteAccountRequest(_SettingsBase):
    password: str


def _check_new_password(pw: str):
    if len(pw) < 8 or len(pw) > 100:
        raise HTTPException(status_code=400, detail="Password must be 8 to 100 characters")
    if not any(c.isupper() for c in pw):
        raise HTTPException(status_code=400, detail="Password must contain at least one uppercase letter")
    if not any(c.islower() for c in pw):
        raise HTTPException(status_code=400, detail="Password must contain at least one lowercase letter")
    if not any(c.isdigit() for c in pw):
        raise HTTPException(status_code=400, detail="Password must contain at least one number")


@router.put("/profile")
async def update_profile(request: ProfileUpdateRequest, current_user: dict = Depends(get_current_user)):
    name = request.fullName.strip()
    if len(name) < 3 or len(name) > 100 or not name.replace(" ", "").isalpha():
        raise HTTPException(status_code=400, detail="Full name must be 3 to 100 letters and spaces")
    org = request.organization.strip()
    if len(org) > 100:
        raise HTTPException(status_code=400, detail="Organization must be at most 100 characters")
    current_user["fullName"] = name
    current_user["organization"] = org
    auth_utils.save_users()
    return {"message": "Profile updated", "fullName": name, "organization": org}


@router.post("/change-password")
async def change_password(request: ChangePasswordRequest, current_user: dict = Depends(get_current_user)):
    if not verify_password(request.currentPassword, current_user["password"]):
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    _check_new_password(request.newPassword)
    if request.newPassword == request.currentPassword:
        raise HTTPException(status_code=400, detail="New password must be different from the current password")
    current_user["password"] = auth_utils.hash_password(request.newPassword)
    auth_utils.save_users()
    return {"message": "Password changed"}


@router.post("/delete-account")
async def delete_account(request: DeleteAccountRequest, current_user: dict = Depends(get_current_user)):
    if not verify_password(request.password, current_user["password"]):
        raise HTTPException(status_code=401, detail="Password is incorrect")
    auth_utils.USERS.pop(current_user["email"], None)
    auth_utils.save_users()
    return {"message": "Account deleted"}