"""全局配置：目录与端口。"""
import os
import sys

# 统一控制台输出编码为 UTF-8，避免在非中文代码页下打印中文报错。
for _stream in (sys.stdout, sys.stderr):
    try:
        if _stream and getattr(_stream, "encoding", "").lower() not in ("utf-8", "utf8"):
            _stream.reconfigure(encoding="utf-8")
    except Exception:
        pass

# 项目根目录 = .../SecureAuthSystem
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CERT_DIR = os.path.join(ROOT, "certs")
STORE_DIR = os.path.join(ROOT, "store")
EVIDENCE_DIR = os.path.join(ROOT, "docs", "evidence")

for _d in (CERT_DIR, STORE_DIR, EVIDENCE_DIR):
    os.makedirs(_d, exist_ok=True)

# ---- CA / 证书文件 ----
CA_CERT = os.path.join(CERT_DIR, "ca.cert.pem")
CA_KEY = os.path.join(CERT_DIR, "ca.key.pem")
SERVER_CERT = os.path.join(CERT_DIR, "server.cert.pem")
SERVER_KEY = os.path.join(CERT_DIR, "server.key.pem")

# ---- 存储文件 ----
USER_DB = os.path.join(STORE_DIR, "users.json")
CRL_FILE = os.path.join(STORE_DIR, "crl.json")

# ---- 网络 ----
WEB_HOST = "127.0.0.1"
WEB_PORT = 8443
CHAT_HOST = "127.0.0.1"
CHAT_PORT = 4422

# ---- CA 主体信息 ----
CA_SUBJECT = {
    "C": "CN", "ST": "Beijing", "L": "Beijing",
    "O": "USTB Secure Auth Lab", "OU": "Network Security",
    "CN": "USTB-SecureAuth Root CA",
}
SERVER_CN = "localhost"
