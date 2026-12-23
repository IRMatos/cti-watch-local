"""Gera o hash Argon2id da senha administrativa, sem gravar a senha em texto puro.

Uso:
    python tools/gerar_hash.py

Copie o hash para auth.admin_password_hash em data/config.json, ou exporte-o em
CTIWATCH_ADMIN_PASSWORD_HASH. Requer `pip install "pwdlib[argon2]"`.
"""
from getpass import getpass

from pwdlib import PasswordHash

if __name__ == "__main__":
    senha = getpass("Senha administrativa: ")
    if not senha:
        raise SystemExit("senha vazia")
    if getpass("Confirme a senha: ") != senha:
        raise SystemExit("as senhas não conferem")
    print(PasswordHash.recommended().hash(senha))
