"""一键演示与自测脚本（生成实验证据，供报告与录屏引用）。

依次执行：
    1. 初始化 CA 与服务器证书；
    2. 运行全部自动化测试（CA / 存储 / 端到端 TLS / Web）；
    3. 导出 PKI 证据：根 CA、服务器证书、样例用户证书的详情与在线验证结果，
       并演示"吊销后验证失败"；
    4. 把所有输出同时写入 docs/evidence/ 下，便于报告截图/引用。
用法： python run_demo.py
"""
import contextlib
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from secauth import config, crypto_util as cu
from secauth.ca import ensure_ca_and_server, CertificateAuthority
from cryptography import x509


class Tee:
    def __init__(self, *streams):
        self.streams = streams
    def write(self, s):
        for st in self.streams:
            st.write(s)
    def flush(self):
        for st in self.streams:
            st.flush()


def banner(t):
    line = "=" * 64
    print(f"\n{line}\n{t}\n{line}")


def main():
    log_path = os.path.join(config.EVIDENCE_DIR, "demo_run.log")
    logf = open(log_path, "w", encoding="utf-8")
    sys.stdout = Tee(sys.__stdout__, logf)

    banner("第 1 步：初始化 CA 与服务器证书")
    ca = ensure_ca_and_server()
    print("根 CA     :", ca.cert.subject.rfc4514_string())
    print("根 CA 指纹:", cu.fingerprint_sha256(ca.cert))

    banner("第 2 步：运行自动化测试套件")
    from tests import test_ca, test_store, test_end_to_end, test_web
    totals = {}
    for name, mod in [("CA 单元测试", test_ca), ("存储测试", test_store),
                      ("端到端 TLS 聊天", test_end_to_end), ("Web 门户", test_web)]:
        banner(f"[测试] {name}")
        rc = mod._run() if hasattr(mod, "_run") else mod.run()
        totals[name] = rc

    banner("第 3 步：PKI 证据导出")
    # 服务器证书
    with open(config.SERVER_CERT, "rb") as f:
        srv = x509.load_pem_x509_certificate(f.read())
    print("\n--- 服务器证书在线验证 ---")
    _print_verify(ca, srv)

    # 样例用户证书：签发 -> 验证(有效) -> 吊销 -> 验证(失败)
    print("\n--- 样例用户证书生命周期演示 ---")
    key, cert = ca.issue_user_cert("demo_user")
    demo_cert_path = os.path.join(config.EVIDENCE_DIR, "demo_user.cert.pem")
    with open(demo_cert_path, "wb") as f:
        f.write(cu.cert_to_pem(cert))
    print(f"已签发 demo_user 证书 -> {demo_cert_path}")
    print("① 吊销前验证：")
    _print_verify(ca, cert)
    ca.revoke(cert.serial_number, "演示吊销")
    print("② 吊销后验证：")
    _print_verify(ca, cert)

    banner("演示完成")
    nfail = sum(totals.values())
    for k, v in totals.items():
        print(f"  {k:16s}: {'全部通过' if v == 0 else str(v)+' 项失败'}")
    print(f"\n证据已保存到： {config.EVIDENCE_DIR}")
    print("\n下一步手动演示：")
    print("  1) 启动 Web 门户 :  python web/web_server.py   -> 浏览器访问 https://127.0.0.1:8443")
    print("  2) 启动聊天服务器:  python chat/chat_server.py")
    print("  3) 启动聊天客户端:  python chat/chat_client_gui.py （开两个窗口互聊）")

    sys.stdout = sys.__stdout__
    logf.close()
    return nfail


def _print_verify(ca: CertificateAuthority, cert):
    v = ca.verify(cert)
    mark = "✔ 通过" if v["ok"] else "✘ 拒绝"
    print(f"   结果: {mark} | {v['reason']}")
    print(f"   主体: {v['subject']}")
    print(f"   序列: {v['serial']}  指纹: {v['fingerprint'][:32]}...")


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
