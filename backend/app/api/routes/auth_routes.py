"""Sign-in, first-run setup, user management and Active Directory settings."""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app import auth
from app.api.deps import get_db
from app.models.user import EXTERNAL_ROLES, ROLE_LABELS, ROLES, User

router = APIRouter(tags=["auth"])


def _out(u: User) -> dict:
    return {"id": str(u.id), "email": u.email, "name": u.name, "role": u.role, "role_label": ROLE_LABELS.get(u.role, u.role),
            "organization": u.organization, "lob_scope": list(u.lob_scope or []), "auth_source": u.auth_source,
            "is_active": u.is_active, "must_change_password": u.must_change_password, "external": u.role in EXTERNAL_ROLES,
            "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None}


def _me(request: Request, db: Session) -> User | None:
    header = request.headers.get("authorization", "")
    token = header[7:] if header.lower().startswith("bearer ") else ""
    return auth.user_from_token(db, token) if token else None


class SetupIn(BaseModel):
    name: str
    email: str
    password: str


class LoginIn(BaseModel):
    email: str
    password: str
    method: str = "local"  # local | ldap


@router.get("/api/auth/status")
def status(request: Request, db: Session = Depends(get_db)) -> dict:
    me = _me(request, db)
    return {"setup_required": db.query(User.id).first() is None, "auth_enabled": auth.auth_enabled(db),
            "ldap_enabled": auth.get_ldap_settings(db)["enabled"], "user": _out(me) if me else None}


@router.post("/api/auth/setup")
def setup(payload: SetupIn, db: Session = Depends(get_db)) -> dict:
    """Creates the first admin. Only works while there are no users."""
    if db.query(User.id).first() is not None:
        raise HTTPException(status_code=409, detail="Setup is already done - sign in instead.")
    problem = auth.password_problem(payload.password)
    if problem:
        raise HTTPException(status_code=400, detail=problem)
    user = User(email=payload.email.strip().lower(), name=payload.name.strip() or payload.email, role="admin",
                password_hash=auth.hash_password(payload.password), last_login_at=datetime.now(timezone.utc))
    db.add(user)
    db.commit()
    return {"token": auth.issue_token(db, user), "user": _out(user)}


@router.post("/api/auth/login")
def login(payload: LoginIn, db: Session = Depends(get_db)) -> dict:
    email = payload.email.strip().lower()
    if payload.method == "ldap":
        ok, message = auth.ldap_authenticate(db, email, payload.password)
        if not ok:
            raise HTTPException(status_code=401, detail=message)
        cfg = auth.get_ldap_settings(db)
        login_id = email if "@" in email else f"{email}@{cfg['allowed_domain'] or 'ad'}"
        user = db.query(User).filter(User.email == login_id).first()
        if user is None:
            user = User(email=login_id, name=email.split("@")[0], role=cfg["default_role"], auth_source="ldap",
                        is_active=True)
            db.add(user)
        elif user.auth_source != "ldap":
            # An AD bind proves the AD account only: it must never open a local (password) account
            # that happens to have the same email.
            raise HTTPException(status_code=403, detail="This account signs in with its password, not Active Directory.")
        if not user.is_active:
            raise HTTPException(status_code=403, detail="This account is disabled.")
    else:
        user = db.query(User).filter(User.email == email).first()
        if user is None or not user.is_active or not auth.verify_password(payload.password, user.password_hash):
            raise HTTPException(status_code=401, detail="Email or password is not right.")
    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    return {"token": auth.issue_token(db, user), "user": _out(user)}


class PasswordIn(BaseModel):
    current_password: str = ""
    new_password: str


@router.post("/api/auth/change-password")
def change_password(payload: PasswordIn, request: Request, db: Session = Depends(get_db)) -> dict:
    me = _me(request, db)
    if me is None:
        raise HTTPException(status_code=401, detail="Sign in required")
    if me.auth_source == "ldap":
        raise HTTPException(status_code=400, detail="Active Directory accounts change their password in AD.")
    if not me.must_change_password and not auth.verify_password(payload.current_password, me.password_hash):
        raise HTTPException(status_code=400, detail="The current password is not right.")
    problem = auth.password_problem(payload.new_password)
    if problem:
        raise HTTPException(status_code=400, detail=problem)
    me.password_hash = auth.hash_password(payload.new_password)
    me.must_change_password = False
    db.commit()
    return {"ok": True}


# --- users (admin) -----------------------------------------------------------------------

class UserIn(BaseModel):
    email: str
    name: str
    role: str = "analyst"
    organization: str | None = None
    lob_scope: list[str] = []
    password: str | None = None


class UserPatch(BaseModel):
    name: str | None = None
    role: str | None = None
    organization: str | None = None
    lob_scope: list[str] | None = None
    is_active: bool | None = None
    password: str | None = None


@router.get("/api/users")
def list_users(db: Session = Depends(get_db)) -> list[dict]:
    return [_out(u) for u in db.query(User).order_by(User.role, User.name).all()]


@router.post("/api/users", status_code=201)
def create_user(payload: UserIn, db: Session = Depends(get_db)) -> dict:
    if payload.role not in ROLES:
        raise HTTPException(status_code=400, detail="Unknown role")
    if payload.role in EXTERNAL_ROLES and not (payload.organization or "").strip():
        raise HTTPException(status_code=400, detail="OEM and MSP accounts need an organization (the name tickets are assigned to).")
    email = payload.email.strip().lower()
    if "@" not in email:
        raise HTTPException(status_code=400, detail="Enter a valid email.")
    if db.query(User.id).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="A user with this email exists.")
    password = payload.password or ""
    if password:
        problem = auth.password_problem(password)
        if problem:
            raise HTTPException(status_code=400, detail=problem)
    user = User(email=email, name=payload.name.strip() or email, role=payload.role,
                organization=(payload.organization or "").strip() or None, lob_scope=payload.lob_scope,
                password_hash=auth.hash_password(password) if password else None,
                must_change_password=bool(password))
    db.add(user)
    db.commit()
    return _out(user)


@router.patch("/api/users/{user_id}")
def update_user(user_id: uuid.UUID, payload: UserPatch, db: Session = Depends(get_db)) -> dict:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    data = payload.model_dump(exclude_unset=True)
    if "role" in data and data["role"] not in ROLES:
        raise HTTPException(status_code=400, detail="Unknown role")
    me = auth.current_user.get()
    if me is not None and me.id == user.id and (data.get("is_active") is False or data.get("role", "admin") != "admin"):
        raise HTTPException(status_code=400, detail="You cannot demote or disable your own account.")
    if data.get("password"):
        problem = auth.password_problem(data["password"])
        if problem:
            raise HTTPException(status_code=400, detail=problem)
        user.password_hash = auth.hash_password(data["password"])
        user.must_change_password = True
    for field in ("name", "role", "organization", "lob_scope", "is_active"):
        if field in data and data[field] is not None:
            setattr(user, field, data[field].strip() if isinstance(data[field], str) else data[field])
    db.commit()
    return _out(user)


# --- Active Directory (admin) --------------------------------------------------------------

@router.get("/api/auth/ldap")
def get_ldap(db: Session = Depends(get_db)) -> dict:
    return auth.get_ldap_settings(db)


@router.put("/api/auth/ldap")
def put_ldap(payload: dict, db: Session = Depends(get_db)) -> dict:
    from app.settings_store import set_setting

    current = auth.get_ldap_settings(db)
    for key in current:
        if key in payload:
            current[key] = payload[key]
    if current["default_role"] not in ("analyst", "viewer"):
        current["default_role"] = "viewer"
    set_setting(db, auth.LDAP_SETTINGS_KEY, current)
    return current


@router.post("/api/auth/ldap/test")
def test_ldap(payload: dict, db: Session = Depends(get_db)) -> dict:
    ok, message = auth.ldap_authenticate(db, str(payload.get("username", "")), str(payload.get("password", "")))
    return {"ok": ok, "detail": "Signed in to Active Directory." if ok else message}
