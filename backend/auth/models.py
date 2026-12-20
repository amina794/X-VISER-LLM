"""
Authentication Pydantic Models
"""
from pydantic import BaseModel, EmailStr, Field, validator
from typing import Optional
from datetime import datetime

class RegisterRequest(BaseModel):
    """Registration request model"""
    fullName: str = Field(..., min_length=3, max_length=100)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=100)
    
    @validator('fullName')
    def validate_fullname(cls, v):
        if not v.replace(' ', '').isalpha():
            raise ValueError('Full name must contain only letters and spaces')
        return v.strip()
    
    @validator('password')
    def validate_password(cls, v):
        if not any(c.isupper() for c in v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not any(c.islower() for c in v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not any(c.isdigit() for c in v):
            raise ValueError('Password must contain at least one number')
        return v

class LoginRequest(BaseModel):
    """Login request model"""
    email: EmailStr
    password: str

class UserResponse(BaseModel):
    """User response model"""
    fullName: str
    email: str
    role: str
    createdAt: Optional[str] = None
    organization: Optional[str] = ""

class TokenResponse(BaseModel):
    """Token response model"""
    access_token: str
    token_type: str = "bearer"
    user: UserResponse

class UserInDB(BaseModel):
    """User database model"""
    fullName: str
    email: str
    password: str
    role: str = "developer"
    createdAt: str = ""
    scans: list = []