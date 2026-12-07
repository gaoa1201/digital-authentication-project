"""CLI：初始化 CA 与服务器证书。

用法： python tools/make_ca.py [--force]
--force 会删除现有 CA/证书并重建（谨慎）。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from secauth import config
from secauth import crypto_util as cu
from secauth.ca import ensure_ca_and_server, CertificateAuthority
from cryptography import x509


def main(argv):
    if "--force" in argv:
        for p in (config.CA_CERT, config.CA_KEY, config.SERVER_CERT, config.SERVER_KEY):
            if os.path.exists(p):
                os.remove(p)
        print("已清除旧的 CA / 服务器证书")
    ca = ensure_ca_and_server()
    print("根 CA 主体 :", ca.cert.subject.rfc4514_string())
    print("根 CA 指纹 :", cu.fingerprint_sha256(ca.cert))
    with open(config.SERVER_CERT, "rb") as f:
        srv = x509.load_pem_x509_certificate(f.read())
    print("服务器证书 :", srv.subject.rfc4514_string())
    print("服务器指纹 :", cu.fingerprint_sha256(srv))
    print("文件输出目录 :", config.CERT_DIR)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
