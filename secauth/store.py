"""用户与证书存储（JSON 持久化，线程安全）。"""
from __future__ import annotations

import datetime
import json
import os
import threading

from cryptography import x509

from . import config
from . import crypto_util as cu


class UserExists(Exception):
    pass


class UserStore:
    def __init__(self, path: str = config.USER_DB):
        self.path = path
        self._lock = threading.RLock()
        if not os.path.exists(self.path):
            self._write({})

    def _read(self) -> dict:
        with open(self.path, "r", encoding="utf-8") as f:
            return json.load(f)

    def _write(self, data: dict) -> None:
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)

    def exists(self, username: str) -> bool:
        with self._lock:
            return username in self._read()

    def register(self, username: str, password: str, cert: x509.Certificate) -> None:
        username = cu.validate_username(username)
        with self._lock:
            data = self._read()
            # Windows 文件名大小写不敏感：Alice 与 alice 会写到同一个 .p12，
            # 因此在注册层做大小写不敏感查重。
            if any(u.casefold() == username.casefold() for u in data):
                raise UserExists(f"用户 {username} 已存在")
            data[username] = {
                "username": username,
                "password": cu.hash_password(password),
                "cert_pem": cu.cert_to_pem(cert).decode(),
                "cert_serial": format(cert.serial_number, "x"),
                "created_at": datetime.datetime.utcnow().isoformat(),
            }
            self._write(data)

    def check_password(self, username: str, password: str) -> bool:
        with self._lock:
            data = self._read()
            if username not in data:
                cu.verify_password(password, "pbkdf2$1$AAAA$AAAA")
                return False
            return cu.verify_password(password, data[username]["password"])

    def get(self, username: str) -> dict | None:
        with self._lock:
            return self._read().get(username)

    def get_cert(self, username: str) -> x509.Certificate | None:
        rec = self.get(username)
        if not rec:
            return None
        return x509.load_pem_x509_certificate(rec["cert_pem"].encode())

    def username_by_serial(self, serial_hex: str) -> str | None:
        with self._lock:
            for u, rec in self._read().items():
                if rec["cert_serial"] == serial_hex:
                    return u
            return None

    def list_users(self) -> list[dict]:
        with self._lock:
            return [
                {"username": u, "created_at": r["created_at"], "serial": r["cert_serial"]}
                for u, r in self._read().items()
            ]
