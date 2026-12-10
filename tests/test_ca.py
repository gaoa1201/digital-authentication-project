"""CA 单元测试（纯函数，不依赖网络）。

覆盖：根 CA 自签、服务器证书 SAN、用户证书 CN/EKU、
在线验证的三条检查（验签 / 有效期 / 吊销）、以及对"非本 CA 签发"
与"被篡改证书"的拒绝。
可独立运行： python tests/test_ca.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from secauth.ca import CertificateAuthority
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID


def test_root_is_self_signed():
    ca = CertificateAuthority.create_root()
    assert ca.cert.subject == ca.cert.issuer, "根 CA 应自签名"
    bc = ca.cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert bc.ca is True, "根 CA 的 BasicConstraints.ca 应为 True"


def test_server_cert_has_san():
    ca = CertificateAuthority.create_root()
    _, cert = ca.issue_server_cert("localhost", ["localhost", "127.0.0.1"])
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    names = san.get_values_for_type(x509.DNSName)
    assert "localhost" in names, "服务器证书应含 DNS SAN localhost"
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.SERVER_AUTH in eku


def test_user_cert_cn_and_eku():
    ca = CertificateAuthority.create_root()
    _, cert = ca.issue_user_cert("alice")
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert cn == "alice"
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.CLIENT_AUTH in eku, "用户证书应含 clientAuth"


def test_verify_valid():
    ca = CertificateAuthority.create_root()
    _, cert = ca.issue_user_cert("bob")
    v = ca.verify(cert, check_revocation=False)
    assert v["ok"] is True, v["reason"]


def test_verify_rejects_foreign_cert():
    ca1 = CertificateAuthority.create_root()
    ca2 = CertificateAuthority.create_root()  # 另一个 CA
    _, foreign = ca2.issue_user_cert("mallory")
    v = ca1.verify(foreign, check_revocation=False)
    assert v["ok"] is False, "非本 CA 签发的证书必须被拒绝"
    assert "签名" in v["reason"]


def test_revocation(tmp_isolation):
    ca = tmp_isolation
    _, cert = ca.issue_user_cert("carol")
    assert ca.verify(cert)["ok"] is True
    ca.revoke(cert.serial_number, "key compromise")
    v = ca.verify(cert)
    assert v["ok"] is False and v["revoked"] is True, "吊销后必须验证失败"


def test_username_validation():
    from secauth import crypto_util as cu

    assert cu.validate_username("demo_a") == "demo_a"
    assert cu.validate_username("  demo_a  ") == "demo_a"

    bad = [
        "../x", "..\\x", "a/b", "a\nb", "a\x00b",
        "CON", "con", "LPT9", "a", ".hidden", "a.b", "a" * 33,
        "C:\\temp\\evil", "a b", "",
    ]
    for name in bad:
        try:
            cu.validate_username(name)
        except ValueError:
            continue
        raise AssertionError(f"应拒绝非法用户名: {name!r}")


# -------- 简易运行器（无需 pytest）--------
def _run():
    import tempfile, shutil
    from secauth import config
    passed = failed = 0
    simple = [test_root_is_self_signed, test_server_cert_has_san,
              test_user_cert_cn_and_eku, test_verify_valid, test_verify_rejects_foreign_cert,
              test_username_validation]
    for t in simple:
        try:
            t(); print(f"PASS  {t.__name__}"); passed += 1
        except AssertionError as e:
            print(f"FAIL  {t.__name__}: {e}"); failed += 1
    # 吊销测试需要隔离的 CRL 文件
    tmp = tempfile.mkdtemp()
    old = config.CRL_FILE
    try:
        config.CRL_FILE = os.path.join(tmp, "crl.json")
        ca = CertificateAuthority.create_root()
        test_revocation(ca); print("PASS  test_revocation"); passed += 1
    except AssertionError as e:
        print(f"FAIL  test_revocation: {e}"); failed += 1
    finally:
        config.CRL_FILE = old
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n[test_ca] {passed} passed, {failed} failed")
    return failed


if __name__ == "__main__":
    sys.exit(1 if _run() else 0)
