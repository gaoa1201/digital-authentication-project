"""CLI：在线验证一张 PEM 证书。

用法： python tools/verify_cert.py <cert.pem>
输出 CA 对该证书的验签 / 有效期 / 吊销检查结果。
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from secauth.ca import CertificateAuthority
from cryptography import x509


def main(argv):
    if len(argv) < 2:
        print("用法: verify_cert.py <cert.pem>")
        return 1
    with open(argv[1], "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    ca = CertificateAuthority.load()
    result = ca.verify(cert)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["ok"] else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
