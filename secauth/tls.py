"""SSLContext 构造工具 —— 这是"配置 SSL / 双向认证"的核心。

对应实验要求：
    * 单向认证：客户端验证服务器证书（浏览器 HTTPS 的默认行为）；
    * 双向认证（高级）：服务器额外要求并验证客户端证书。
通过是否设置 ``verify_mode = CERT_REQUIRED`` 以及是否 load 对端 CA
来切换单向 / 双向。所有 Context 都把本系统的根 CA 作为唯一信任锚，
从而形成一条完整可控的信任链。
"""
from __future__ import annotations

import ssl

from . import config


def server_context(mutual_tls: bool) -> ssl.SSLContext:
    """服务器端 SSLContext。

    mutual_tls=False -> 仅出示服务器证书（单向认证）
    mutual_tls=True  -> 额外要求客户端出示由本 CA 签发的证书（双向认证）
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=config.SERVER_CERT, keyfile=config.SERVER_KEY)
    if mutual_tls:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=config.CA_CERT)  # 只信任本 CA 签发的客户端证书
    return ctx


def client_context(
    client_cert: str | None = None,
    client_key: str | None = None,
    check_hostname: bool = True,
) -> ssl.SSLContext:
    """客户端 SSLContext。

    * 始终校验服务器证书（信任锚 = 本 CA 根证书）—— 单向认证；
    * 若提供 client_cert/key，则在双向认证时出示自己的证书。
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cafile=config.CA_CERT)
    ctx.check_hostname = check_hostname
    ctx.verify_mode = ssl.CERT_REQUIRED
    if client_cert and client_key:
        ctx.load_cert_chain(certfile=client_cert, keyfile=client_key)
    return ctx
