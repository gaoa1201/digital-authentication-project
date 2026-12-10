"""CLI：为用户签发客户端证书并输出 PEM（不经过 Web 门户）。

用法： python tools/issue_cert.py <username> [out_dir]
生成 <username>.cert.pem 与 <username>.key.pem。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from secauth import config
from secauth import crypto_util as cu
from secauth.ca import CertificateAuthority


def main(argv):
    if len(argv) < 2:
        print("用法: issue_cert.py <username> [out_dir]")
        return 1
    username = argv[1]
    try:
        username = cu.validate_username(username)
    except ValueError as e:
        print(f"错误：{e}")
        return 1
    out_dir = argv[2] if len(argv) > 2 else config.CERT_DIR
    os.makedirs(out_dir, exist_ok=True)
    ca = CertificateAuthority.load()
    key, cert = ca.issue_user_cert(username)
    cert_path = os.path.join(out_dir, f"{username}.cert.pem")
    key_path = os.path.join(out_dir, f"{username}.key.pem")
    with open(cert_path, "wb") as f:
        f.write(cu.cert_to_pem(cert))
    with open(key_path, "wb") as f:
        f.write(cu.private_key_to_pem(key))
    print("已签发客户端证书：")
    print("  证书:", cert_path)
    print("  私钥:", key_path)
    print("  CN  :", username)
    print("  指纹:", cu.fingerprint_sha256(cert))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
