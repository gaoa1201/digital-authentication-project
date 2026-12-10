"""自建证书颁发机构 (CA)。

职责：
    1. 创建根 CA（自签名根证书，即实验要求的"自验证证书"的信任锚）；
    2. 签发 **服务器证书**（含 SAN，供 HTTPS / 聊天服务器使用）；
    3. 签发 **用户(客户端)证书**（CN=用户名，含 clientAuth 扩展，用于双向认证）；
    4. **在线验证**任意证书：验签 + 有效期 + 吊销(CRL) 检查；
    5. 维护 CRL（证书吊销列表）。

全部基于 ``cryptography`` 库，纯软件实现，可在 Windows/Linux/macOS 运行。
"""
from __future__ import annotations

import datetime
import json
import os
from typing import Optional

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from . import config
from . import crypto_util as cu

_ONE_DAY = datetime.timedelta(days=1)


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _name(d: dict) -> x509.Name:
    oid_map = {
        "C": NameOID.COUNTRY_NAME,
        "ST": NameOID.STATE_OR_PROVINCE_NAME,
        "L": NameOID.LOCALITY_NAME,
        "O": NameOID.ORGANIZATION_NAME,
        "OU": NameOID.ORGANIZATIONAL_UNIT_NAME,
        "CN": NameOID.COMMON_NAME,
    }
    return x509.Name([x509.NameAttribute(oid_map[k], v) for k, v in d.items() if k in oid_map])


class CertificateAuthority:
    """CA 实体。初始化后可反复签发/验证证书。"""

    def __init__(self, cert: x509.Certificate, key: rsa.RSAPrivateKey):
        self.cert = cert
        self.key = key

    # ---------------------------------------------------------- 创建 / 加载
    @classmethod
    def create_root(cls, valid_days: int = 3650) -> "CertificateAuthority":
        """生成一个全新的自签名根 CA。"""
        key = cu.generate_rsa_key(4096)
        subject = issuer = _name(config.CA_SUBJECT)
        now = _utcnow()
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _ONE_DAY)
            .not_valid_after(now + datetime.timedelta(days=valid_days))
            # CA:TRUE，允许其作为签发者
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, key_cert_sign=True, crl_sign=True,
                    key_encipherment=False, content_commitment=False,
                    data_encipherment=False, key_agreement=False,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
            )
            .sign(key, hashes.SHA256())
        )
        return cls(cert, key)

    @classmethod
    def load(cls) -> "CertificateAuthority":
        """从磁盘加载已初始化的 CA。"""
        with open(config.CA_CERT, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        with open(config.CA_KEY, "rb") as f:
            key = serialization.load_pem_private_key(f.read(), password=None)
        return cls(cert, key)

    @staticmethod
    def exists() -> bool:
        return os.path.exists(config.CA_CERT) and os.path.exists(config.CA_KEY)

    def save(self) -> None:
        with open(config.CA_CERT, "wb") as f:
            f.write(cu.cert_to_pem(self.cert))
        with open(config.CA_KEY, "wb") as f:
            f.write(cu.private_key_to_pem(self.key))

    # ---------------------------------------------------------- 签发
    def _issue(
        self,
        subject: x509.Name,
        pubkey: rsa.RSAPublicKey,
        *,
        server: bool,
        sans: Optional[list[str]] = None,
        valid_days: int = 825,
    ) -> x509.Certificate:
        now = _utcnow()
        eku = (
            ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
        )
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.cert.subject)
            .public_key(pubkey)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _ONE_DAY)
            .not_valid_after(now + datetime.timedelta(days=valid_days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()),
                critical=False,
            )
        )
        if sans:
            san_objs = []
            for s in sans:
                try:
                    import ipaddress
                    san_objs.append(x509.IPAddress(ipaddress.ip_address(s)))
                except ValueError:
                    san_objs.append(x509.DNSName(s))
            builder = builder.add_extension(x509.SubjectAlternativeName(san_objs), critical=False)
        return builder.sign(self.key, hashes.SHA256())

    def issue_server_cert(self, cn: str, sans: list[str]):
        """签发服务器证书，返回 (私钥, 证书)。"""
        key = cu.generate_rsa_key(2048)
        subject = _name({**config.CA_SUBJECT, "CN": cn, "OU": "TLS Server"})
        cert = self._issue(subject, key.public_key(), server=True, sans=sans)
        return key, cert

    def issue_user_cert(self, username: str, valid_days: int = 825):
        """为用户签发客户端证书（CN=用户名），返回 (私钥, 证书)。"""
        username = cu.validate_username(username)
        key = cu.generate_rsa_key(2048)
        subject = _name(
            {"C": "CN", "O": "USTB Secure Auth Lab", "OU": "Chat User", "CN": username}
        )
        cert = self._issue(subject, key.public_key(), server=False, valid_days=valid_days)
        return key, cert

    # ---------------------------------------------------------- 在线验证
    def verify(self, cert: x509.Certificate, check_revocation: bool = True) -> dict:
        """在线验证一张证书。返回结构化结果 dict：

        {ok, reason, subject, serial, not_before, not_after, revoked}
        依次检查：① 签名是否由本 CA 私钥签发；② 有效期；③ 是否被吊销。
        """
        result = {
            "ok": False,
            "reason": "",
            "subject": cert.subject.rfc4514_string(),
            "serial": format(cert.serial_number, "x"),
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "revoked": False,
            "fingerprint": cu.fingerprint_sha256(cert),
        }
        # ① 验签：用 CA 公钥验证证书签名
        try:
            self.cert.public_key().verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                cert.signature_hash_algorithm,
            )
        except Exception:
            result["reason"] = "签名验证失败：该证书并非本 CA 签发"
            return result
        # ② 有效期
        now = _utcnow()
        if now < cert.not_valid_before_utc:
            result["reason"] = "证书尚未生效"
            return result
        if now > cert.not_valid_after_utc:
            result["reason"] = "证书已过期"
            return result
        # ③ 吊销
        if check_revocation and self.is_revoked(cert.serial_number):
            result["revoked"] = True
            result["reason"] = "证书已被吊销 (在 CRL 中)"
            return result
        result["ok"] = True
        result["reason"] = "证书有效"
        return result

    # ---------------------------------------------------------- CRL 吊销
    def _load_crl(self) -> dict:
        if os.path.exists(config.CRL_FILE):
            with open(config.CRL_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        return {"revoked": []}

    def revoke(self, serial: int, reason: str = "unspecified") -> None:
        crl = self._load_crl()
        entry = {
            "serial": format(serial, "x"),
            "reason": reason,
            "revoked_at": _utcnow().isoformat(),
        }
        if not any(e["serial"] == entry["serial"] for e in crl["revoked"]):
            crl["revoked"].append(entry)
        with open(config.CRL_FILE, "w", encoding="utf-8") as f:
            json.dump(crl, f, ensure_ascii=False, indent=2)

    def is_revoked(self, serial: int) -> bool:
        crl = self._load_crl()
        s = format(serial, "x")
        return any(e["serial"] == s for e in crl["revoked"])


def ensure_ca_and_server() -> CertificateAuthority:
    """幂等初始化：若 CA / 服务器证书不存在则创建并落盘。"""
    if CertificateAuthority.exists():
        ca = CertificateAuthority.load()
    else:
        ca = CertificateAuthority.create_root()
        ca.save()
    if not (os.path.exists(config.SERVER_CERT) and os.path.exists(config.SERVER_KEY)):
        key, cert = ca.issue_server_cert(config.SERVER_CN, ["localhost", "127.0.0.1"])
        with open(config.SERVER_KEY, "wb") as f:
            f.write(cu.private_key_to_pem(key))
        with open(config.SERVER_CERT, "wb") as f:
            f.write(cu.cert_to_pem(cert))
    return ca
