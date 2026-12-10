"""口令散列与用户库测试。 python tests/test_store.py"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from secauth import crypto_util as cu
from secauth.ca import CertificateAuthority
from secauth.store import UserStore, UserExists


def test_password_hash_roundtrip():
    h = cu.hash_password("Secret123")
    assert h.startswith("pbkdf2$")
    assert cu.verify_password("Secret123", h) is True
    assert cu.verify_password("wrong", h) is False
    assert cu.hash_password("Secret123") != h


def test_register_and_auth():
    tmp = tempfile.mkdtemp()
    store = UserStore(os.path.join(tmp, "users.json"))
    ca = CertificateAuthority.create_root()
    _, cert = ca.issue_user_cert("dave")
    store.register("dave", "pw123456", cert)
    assert store.exists("dave")
    assert store.check_password("dave", "pw123456") is True
    assert store.check_password("dave", "bad") is False
    assert store.check_password("ghost", "x") is False
    try:
        store.register("dave", "x", cert)
        raise AssertionError("重复注册未报错")
    except UserExists:
        pass
    try:
        store.register("DAVE", "x", cert)
        raise AssertionError("大小写变体注册未报错")
    except UserExists:
        pass
    for bad_name in ("../evil", "CON"):
        try:
            store.register(bad_name, "x", cert)
            raise AssertionError(f"非法用户名未报错: {bad_name!r}")
        except ValueError:
            pass
    got = store.get_cert("dave")
    assert got.serial_number == cert.serial_number
    assert store.username_by_serial(format(cert.serial_number, "x")) == "dave"


def _run():
    passed = failed = 0
    for t in (test_password_hash_roundtrip, test_register_and_auth):
        try:
            t(); print(f"PASS  {t.__name__}"); passed += 1
        except AssertionError as e:
            print(f"FAIL  {t.__name__}: {e}"); failed += 1
    print(f"\n[test_store] {passed} passed, {failed} failed")
    return failed


if __name__ == "__main__":
    sys.exit(1 if _run() else 0)
