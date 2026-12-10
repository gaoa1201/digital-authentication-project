"""底层密码学工具：RSA 密钥、证书指纹、口令散列(PBKDF2)、PKCS#12 打包。"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography import x509


def generate_rsa_key(bits: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def private_key_to_pem(key: rsa.RSAPrivateKey, password: bytes | None = None) -> bytes:
    enc = (serialization.BestAvailableEncryption(password) if password
           else serialization.NoEncryption())
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=enc,
    )


def cert_to_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def fingerprint_sha256(cert: x509.Certificate) -> str:
    fp = cert.fingerprint(hashes.SHA256())
    return ":".join(f"{b:02X}" for b in fp)


_PBKDF2_ITER = 200_000

# 登录名会进入证书 CN、users.json 的键和 <username>.p12 文件名，
# 因此只允许"文件名安全 + CN 安全"的字符。
_USERNAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{2,31}")
_WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def validate_username(username: str) -> str:
    """校验并返回去空白后的用户名；非法时抛出 ValueError。"""
    if not isinstance(username, str):
        raise ValueError("用户名必须是字符串")
    username = username.strip()
    if not _USERNAME_RE.fullmatch(username):
        raise ValueError(
            "用户名需以字母开头，3-32 位，仅限字母、数字、下划线、连字符"
        )
    if username.upper() in _WINDOWS_RESERVED:
        raise ValueError("该用户名为 Windows 系统保留名，请更换")
    return username


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITER)
    return "pbkdf2${}${}${}".format(
        _PBKDF2_ITER, base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iters, salt_b64, hash_b64 = stored.split("$")
        assert scheme == "pbkdf2"
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iters))
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


def build_pkcs12(name, key, cert, ca_cert, password) -> bytes:
    return pkcs12.serialize_key_and_certificates(
        name=name.encode("utf-8"), key=key, cert=cert, cas=[ca_cert],
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode("utf-8")),
    )
