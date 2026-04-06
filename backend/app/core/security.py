from datetime import datetime, timedelta
from jose import jwt
import os
import bcrypt
import hashlib

# Password hashing using direct bcrypt with optional SHA-256 prehashing for
# inputs longer than 72 bytes. This preserves compatibility by attempting a
# direct bcrypt check first, then a prehashed check.

SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = os.getenv("ALGORITHM")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES"))


def _maybe_prehash(password: bytes) -> bytes:
    if len(password) > 72:
        return hashlib.sha256(password).digest()
    return password


def hash_password(password: str) -> str:
    pw_bytes = password.encode("utf-8")
    to_hash = _maybe_prehash(pw_bytes)
    hashed = bcrypt.hashpw(to_hash, bcrypt.gensalt())
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    pw_bytes = plain_password.encode("utf-8")
    hashed_bytes = hashed_password.encode("utf-8")

    try:
        if bcrypt.checkpw(pw_bytes, hashed_bytes):
            return True
    except Exception:
        pass

    try:
        pre = _maybe_prehash(pw_bytes)
        return bcrypt.checkpw(pre, hashed_bytes)
    except Exception:
        return False

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

def get_current_user(token: str = Depends(oauth2_scheme), db=Depends(lambda: None)):
    from app.database import get_db
    from app.models.user import User

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: str = payload.get("sub")
        if user_id is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token"
            )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token"
        )

    db = next(get_db())
    user = db.query(User).filter(User.id == int(user_id)).first()

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found"
        )

    return user
