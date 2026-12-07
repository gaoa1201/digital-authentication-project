"""端到端测试：真实 TLS 双向认证聊天。 python tests/test_end_to_end.py

1. 初始化 CA；2. 启动聊天服务器（双向认证）；3. 注册 alice、bob；
4. 两客户端经 TLS 连接 -> 断言会话密钥已协商、双向认证通过；
5. alice 私聊 bob，断言送达且内容一致；
6. 安全测试：外来 CA 证书被拒；证书与声明身份不符被拒。
"""
import os
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from secauth import config, crypto_util as cu
from secauth.ca import ensure_ca_and_server, CertificateAuthority
from secauth.store import UserStore
from chat.chat_server import ChatServer
from chat.connection import ChatConnection

TEST_PORT = 14422
RESULTS = []


def _export(ca, store, user, pwd, d):
    key, cert = ca.issue_user_cert(user)
    data = store._read()
    data.pop(user, None)
    store._write(data)
    store.register(user, pwd, cert)
    cp = os.path.join(d, f"{user}.cert.pem"); kp = os.path.join(d, f"{user}.key.pem")
    open(cp, "wb").write(cu.cert_to_pem(cert))
    open(kp, "wb").write(cu.private_key_to_pem(key))
    return cp, kp, cert


def run():
    ca = ensure_ca_and_server()
    store = UserStore()
    d = tempfile.mkdtemp()
    srv = ChatServer(mutual_tls=True, port=TEST_PORT)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.6)

    def check(name, cond, info=""):
        RESULTS.append((name, cond))
        print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f"  ({info})" if info and not cond else ""))

    try:
        a_cp, a_kp, a_cert = _export(ca, store, "alice", "alicepw1", d)
        b_cp, b_kp, b_cert = _export(ca, store, "bob", "bobpw123", d)

        inbox_b = []
        alice = ChatConnection("alice", a_cp, a_kp, port=TEST_PORT)
        bob = ChatConnection("bob", b_cp, b_kp, port=TEST_PORT)
        bob.on_message = lambda m: inbox_b.append(m)

        wa = alice.connect(); bob.connect(); time.sleep(0.3)
        check("会话密钥已协商(alice)", alice.cipher is not None and alice.cipher[2] >= 128, str(alice.cipher))
        check("双向认证模式已启用", wa.get("mutual_tls") is True)
        check("服务器按证书CN绑定身份", wa.get("user") == "alice", wa.get("user"))

        alice.send_chat("hello bob, 这是加密消息", to="bob"); time.sleep(0.5)
        check("点对点消息送达 bob", len(inbox_b) >= 1, f"收到{len(inbox_b)}条")
        if inbox_b:
            m = inbox_b[-1]
            check("消息内容完整且来源正确",
                  m["text"] == "hello bob, 这是加密消息" and m["from"] == "alice")
        alice.close(); bob.close(); time.sleep(0.2)

        # 安全测试 a：外来 CA 证书
        rogue = CertificateAuthority.create_root()
        rk, rc = rogue.issue_user_cert("alice")
        rcp = os.path.join(d, "rogue.cert.pem"); rkp = os.path.join(d, "rogue.key.pem")
        open(rcp, "wb").write(cu.cert_to_pem(rc)); open(rkp, "wb").write(cu.private_key_to_pem(rk))
        rejected = False
        try:
            ChatConnection("alice", rcp, rkp, port=TEST_PORT).connect()
        except Exception:
            rejected = True
        check("拒绝外来CA签发的客户端证书(TLS握手失败)", rejected)

        # 安全测试 b：证书与声明身份不符
        import socket
        from secauth import tls as _tls, protocol as _proto
        ctx = _tls.client_context(a_cp, a_kp, check_hostname=True)
        s = ctx.wrap_socket(socket.create_connection((config.CHAT_HOST, TEST_PORT)),
                            server_hostname="localhost")
        _proto.send_msg(s, {"type": "hello", "user": "bob"})
        resp = _proto.recv_msg(s)
        check("拒绝证书与声明身份不符", resp.get("type") == "system", str(resp))
        s.close()
    finally:
        srv.stop()

    failed = sum(1 for _, ok in RESULTS if not ok)
    print(f"\n[test_end_to_end] {len(RESULTS)-failed} passed, {failed} failed")
    return failed


if __name__ == "__main__":
    sys.exit(1 if run() else 0)
