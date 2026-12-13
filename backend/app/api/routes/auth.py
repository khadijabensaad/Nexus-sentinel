from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request
from fastapi.security import OAuth2PasswordRequestForm
from fastapi import Depends
from sqlalchemy import select

from app.api.deps import DB, CurrentUser, UserManager, audit
from app.core.scope import SlidingWindowLimiter, RateLimitError
from app.core.security import ROLE_PERMISSIONS, create_access_token, hash_password, verify_password
from app.models import Role, User
from app.schemas import LoginIn, UserCreate, UserUpdate

router = APIRouter(prefix="/auth", tags=["auth"])
_login_limiter = SlidingWindowLimiter(10, 60)


def user_to_dict(u: User) -> dict:
    return {"id": u.id, "email": u.email, "full_name": u.full_name, "role": u.role.name, "is_active": u.is_active,
            "last_login": u.last_login, "created_at": u.created_at,
            "permissions": sorted(ROLE_PERMISSIONS.get(u.role.name, set()))}


def _login(db, email: str, password: str, request: Request) -> dict:
    try:
        _login_limiter.hit(request.client.host if request.client else "unknown")
    except RateLimitError:
        raise HTTPException(429, "Too many sign-in attempts. Wait a minute and try again.")
    user = db.scalar(select(User).where(User.email == email.lower()))
    if not user or not user.is_active or not verify_password(password, user.password_hash):
        raise HTTPException(401, "Email or password is incorrect.")
    user.last_login = datetime.now(timezone.utc)
    db.commit()
    audit(db, user, "login", request=request)
    return {"access_token": create_access_token(user.email, user.role.name), "token_type": "bearer",
            "user": user_to_dict(user)}


@router.post("/login")
def login(body: LoginIn, db: DB, request: Request):
    return _login(db, body.email, body.password, request)


@router.post("/token", include_in_schema=True, summary="OAuth2 form login (Swagger 'Authorize')")
def token(db: DB, request: Request, form: OAuth2PasswordRequestForm = Depends()):
    return _login(db, form.username, form.password, request)


@router.get("/me")
def me(user: CurrentUser):
    return user_to_dict(user)


@router.get("/users")
def list_users(db: DB, _: UserManager):
    return [user_to_dict(u) for u in db.scalars(select(User).order_by(User.id))]


@router.post("/users", status_code=201)
def create_user(body: UserCreate, db: DB, admin: UserManager, request: Request):
    if db.scalar(select(User).where(User.email == body.email.lower())):
        raise HTTPException(409, "A user with this email already exists.")
    role = db.scalar(select(Role).where(Role.name == body.role))
    u = User(email=body.email.lower(), full_name=body.full_name, password_hash=hash_password(body.password), role_id=role.id)
    db.add(u)
    db.commit()
    db.refresh(u)
    audit(db, admin, "user.create", u.email, {"role": body.role}, request)
    return user_to_dict(u)


@router.patch("/users/{user_id}")
def update_user(user_id: int, body: UserUpdate, db: DB, admin: UserManager, request: Request):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(404, "User not found.")
    if u.id == admin.id and (body.is_active is False or (body.role and body.role != "admin")):
        raise HTTPException(400, "You cannot deactivate or demote your own account.")
    if body.full_name is not None:
        u.full_name = body.full_name
    if body.role:
        u.role_id = db.scalar(select(Role.id).where(Role.name == body.role))
    if body.is_active is not None:
        u.is_active = body.is_active
    if body.password:
        u.password_hash = hash_password(body.password)
    db.commit()
    db.refresh(u)
    audit(db, admin, "user.update", u.email, body.model_dump(exclude={"password"}, exclude_none=True), request)
    return user_to_dict(u)
