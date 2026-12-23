"""Autenticação administrativa opcional (opt-in) do CTI Watch Local.

Uma única conta administrativa local. A senha é guardada só como hash Argon2id. A sessão usa um
cookie assinado (SessionMiddleware) e as operações mutáveis exigem token CSRF. Tudo isto só entra
em ação quando `auth.enabled = true` na configuração; no uso local padrão o app roda sem login.

As dependências (pwdlib, itsdangerous) só são necessárias quando a autenticação está ligada, por
isso o pwdlib é importado sob demanda — importar este módulo não exige tê-las instaladas.
"""
import hmac
import os
import secrets

from fastapi import HTTPException, Request
from pydantic import BaseModel, Field

SESSION_USER = "user"
SESSION_CSRF = "csrf"
CSRF_HEADER = "X-CSRF-Token"
MUTATING = {"POST", "PUT", "PATCH", "DELETE"}


class LoginRequest(BaseModel):
    password: str = Field(min_length=1, max_length=512)


def _hasher():
    from pwdlib import PasswordHash  # import tardio: só quando a autenticação é usada
    return PasswordHash.recommended()


def enabled(cfg: dict) -> bool:
    return bool((cfg.get("auth") or {}).get("enabled"))


def session_secret() -> str:
    value = os.getenv("CTIWATCH_SESSION_SECRET", "").strip()
    if len(value) < 32:
        raise RuntimeError(
            "Autenticação ligada: defina CTIWATCH_SESSION_SECRET com 32+ caracteres "
            '(gere com: python -c "import secrets; print(secrets.token_urlsafe(48))").'
        )
    return value


def configured_hash(cfg: dict) -> str:
    return ((cfg.get("auth") or {}).get("admin_password_hash") or "").strip()


def hash_password(password: str) -> str:
    return _hasher().hash(password)


def verify_password(password: str, cfg: dict) -> bool:
    stored = configured_hash(cfg)
    if not stored:
        return False
    try:
        return _hasher().verify(password, stored)
    except Exception:
        return False


def login(request: Request, password: str, cfg: dict) -> str:
    if not verify_password(password, cfg):
        raise HTTPException(status_code=401, detail="Senha inválida")
    request.session.clear()          # rotaciona a sessão após autenticar (evita fixation)
    request.session[SESSION_USER] = "admin"
    csrf = secrets.token_urlsafe(32)
    request.session[SESSION_CSRF] = csrf
    return csrf


def logout(request: Request) -> None:
    request.session.clear()


def csrf_ok(request: Request) -> bool:
    expected = request.session.get(SESSION_CSRF, "")
    received = request.headers.get(CSRF_HEADER, "")
    return bool(expected) and bool(received) and hmac.compare_digest(expected, received)
