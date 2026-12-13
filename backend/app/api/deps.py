"""Shared API dependencies: DB session, authentication, RBAC, mode, audit log."""
from __future__ import annotations

from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import decode_token, has_permission
from app.database.session import get_db
from app.models import AuditLog, User
from app.services.mode import get_mode

oauth2 = OAuth2PasswordBearer(tokenUrl="/api/auth/login", auto_error=False)

DB = Annotated[Session, Depends(get_db)]


def get_current_user(db: DB, token: Annotated[str | None, Depends(oauth2)]) -> User:
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated.", headers={"WWW-Authenticate": "Bearer"})
    try:
        payload = decode_token(token)
    except jwt.ExpiredSignatureError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expired. Sign in again.")
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid token.")
    user = db.scalar(select(User).where(User.email == payload.get("sub")))
    if not user or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User inactive or not found.")
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require(permission: str):
    def _dep(user: CurrentUser) -> User:
        if not has_permission(user.role.name, permission):
            raise HTTPException(status.HTTP_403_FORBIDDEN,
                                f"Your role ({user.role.name}) does not allow this action ({permission}).")
        return user

    return _dep


Reader = Annotated[User, Depends(require("read"))]
Operator = Annotated[User, Depends(require("operate"))]
Admin = Annotated[User, Depends(require("configure"))]
UserManager = Annotated[User, Depends(require("manage_users"))]


def current_mode(db: DB) -> str:
    return get_mode(db)


Mode = Annotated[str, Depends(current_mode)]


def require_live(mode: Mode) -> str:
    if mode != "live":
        raise HTTPException(status.HTTP_409_CONFLICT,
                            "This action touches real systems and only runs in Live Mode. Switch the mode in the top bar; "
                            "demo data stays separate.")
    return mode


LiveOnly = Annotated[str, Depends(require_live)]


def audit(db: Session, user: User, action: str, resource: str = "", details: dict | None = None,
          request: Request | None = None) -> None:
    db.add(AuditLog(user_email=user.email, action=action, resource=resource, details=details or {},
                    client_ip=request.client.host if request and request.client else None))
    db.commit()
