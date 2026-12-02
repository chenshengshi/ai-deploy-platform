"""Authentication endpoints and password-policy enforcement."""

import json
import re
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from .audit import audit
from .auth import SESSION_COOKIE_NAME, current_user, hash_password, token_for, verify_password
from .database import get_db
from .login_security import clear_login_failures, enforce_login_source_limit, login_source_ip, record_login_failure
from .models import PasswordHistory, SecurityConfig, User
from .schemas import LoginIn, PasswordChange, TokenOut, UserOut
from .system_settings.security import get_security_config


router = APIRouter()


def validate_password(value: str, policy: SecurityConfig, db: Session, user: User | None = None) -> None:
    errors = []
    if len(value) < policy.min_password_length:
        errors.append(f"至少 {policy.min_password_length} 位")
    if policy.require_lowercase and not re.search(r"[a-z]", value): errors.append("小写字母")
    if policy.require_uppercase and not re.search(r"[A-Z]", value): errors.append("大写字母")
    if policy.require_digit and not re.search(r"\d", value): errors.append("数字")
    if policy.require_special and not re.search(r"[^A-Za-z0-9]", value): errors.append("特殊字符")
    if policy.max_repeated_chars and re.search(r"(.)\1{" + str(policy.max_repeated_chars) + r",}", value):
        errors.append(f"同一字符不能连续超过 {policy.max_repeated_chars} 次")
    if user and policy.password_min_age_days and user.password_changed_at:
        changed = user.password_changed_at if user.password_changed_at.tzinfo else user.password_changed_at.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) < changed + timedelta(days=policy.password_min_age_days):
            errors.append(f"密码至少使用 {policy.password_min_age_days} 天后才能更换")
    if user and policy.password_history_count:
        history = db.scalars(select(PasswordHistory).where(PasswordHistory.user_id == user.id).order_by(desc(PasswordHistory.created_at)).limit(policy.password_history_count)).all()
        if verify_password(value, user.password_hash) or any(verify_password(value, item.password_hash) for item in history):
            errors.append(f"不能使用最近 {policy.password_history_count} 次密码")
    if errors:
        raise HTTPException(400, "密码不符合安全策略：" + "、".join(errors))


@router.post("/api/auth/login", response_model=TokenOut)
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    source_ip = login_source_ip(request)
    enforce_login_source_limit(source_ip)
    user = db.scalar(select(User).where(User.username == body.username))
    policy = get_security_config(db)
    now = datetime.now(timezone.utc)
    if user and user.locked_until:
        locked_until = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=timezone.utc)
        if locked_until > now:
            remaining = max(1, int((locked_until - now).total_seconds() / 60) + 1)
            audit(db, user, "login_failed", "auth", detail=json.dumps({"username": body.username, "ip": source_ip, "result": "账号已锁定"}, ensure_ascii=False))
            db.commit()
            raise HTTPException(status_code=423, detail=f"账号已锁定，请在 {remaining} 分钟后重试")
        user.locked_until = None
        user.failed_login_attempts = 0
    if not user or not user.active or not verify_password(body.password, user.password_hash):
        record_login_failure(source_ip)
        detail = "用户名或密码错误"
        if user and user.active:
            user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
            if user.failed_login_attempts >= policy.login_max_attempts:
                user.locked_until = now + timedelta(minutes=policy.login_lock_minutes)
                user.failed_login_attempts = 0
                detail = f"登录失败次数过多，账号已锁定 {policy.login_lock_minutes} 分钟"
            else:
                detail = f"用户名或密码错误，还可尝试 {policy.login_max_attempts - user.failed_login_attempts} 次"
        audit(db, user, "login_failed", "auth", detail=json.dumps({"username": body.username, "ip": source_ip, "result": detail}, ensure_ascii=False))
        db.commit()
        raise HTTPException(status_code=401, detail=detail)
    clear_login_failures(source_ip)
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    user.last_login_ip = source_ip
    user.last_active_at = now
    audit(db, user, "login", "auth", detail=json.dumps({"username": user.username, "ip": source_ip, "result": "登录成功"}, ensure_ascii=False))
    db.commit()
    access_token = token_for(user, policy.session_timeout_minutes)
    forwarded_scheme = request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
    response.set_cookie(SESSION_COOKIE_NAME, access_token, max_age=policy.session_timeout_minutes * 60,
                        httponly=True, secure=forwarded_scheme == "https" or request.url.scheme == "https",
                        samesite="strict", path="/")
    return TokenOut(access_token=access_token)


@router.get("/api/auth/me", response_model=UserOut)
def me(user: User = Depends(current_user)):
    return user


@router.post("/api/auth/heartbeat")
def heartbeat(db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Record an active browser page without extending the signed session."""
    now = datetime.now(timezone.utc)
    previous = user.last_active_at
    if not previous or (now - (previous if previous.tzinfo else previous.replace(tzinfo=timezone.utc))).total_seconds() >= 30:
        user.last_active_at = now
        db.commit()
    return {"ok": True}


@router.post("/api/auth/logout")
def logout_session(request: Request, response: Response, db: Session = Depends(get_db), user: User = Depends(current_user)):
    source_ip = login_source_ip(request)
    audit(db, user, "logout", "auth", detail=json.dumps({"username": user.username, "ip": source_ip, "result": "退出登录"}, ensure_ascii=False))
    db.commit()
    response.delete_cookie(SESSION_COOKIE_NAME, path="/", samesite="strict")
    return {"ok": True}


@router.post("/api/auth/change-password")
def change_own_password(body: PasswordChange, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(400, "当前密码不正确")
    if body.current_password == body.new_password:
        raise HTTPException(400, "新密码不能与当前密码相同")
    validate_password(body.new_password, get_security_config(db), db, user)
    db.add(PasswordHistory(user_id=user.id, password_hash=user.password_hash))
    user.password_hash = hash_password(body.new_password)
    user.password_changed_at = datetime.now(timezone.utc)
    audit(db, user, "change_own_password", "user", user.id)
    db.commit()
    return {"ok": True, "message": "密码修改成功"}
