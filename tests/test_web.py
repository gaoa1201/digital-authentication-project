"""Web 门户 HTTPS 测试。 python tests/test_web.py

启动门户于隔离端口，用"信任本 CA"的 TLS 客户端验证：
服务器证书可被 CA 校验（单向认证）、注册、口令登录、会话、错误口令被拒。
"""
import http.client
import os
import ssl
import sys
import threading
import time
import urllib.parse
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from secauth import config, tls
from web import web_server

TEST_PORT = 18443
RESULTS = []


def run():
    httpd = ThreadingHTTPServer((config.WEB_HOST, TEST_PORT), web_server.Handler)
    httpd.socket = tls.server_context(mutual_tls=False).wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    time.sleep(0.4)
    cctx = ssl.create_default_context(cafile=config.CA_CERT)

    def conn():
        return http.client.HTTPSConnection(config.WEB_HOST, TEST_PORT, context=cctx)

    def check(name, cond, info=""):
        RESULTS.append((name, cond))
        print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f"  ({info})" if info and not cond else ""))

    import uuid
    user = "web_" + uuid.uuid4().hex[:6]
    pwd = "webpass123"
    try:
        c = conn(); c.request("GET", "/"); r = c.getresponse(); body = r.read().decode(); c.close()
        check("单向认证: CA 校验服务器证书通过, 首页可访问", r.status == 200 and "安全认证系统" in body)

        data = urllib.parse.urlencode({"username": user, "password": pwd})
        c = conn(); c.request("POST", "/register", data,
                              {"Content-Type": "application/x-www-form-urlencoded"})
        r = c.getresponse(); body = r.read().decode(); c.close()
        check("注册成功并签发证书", r.status == 200 and "注册成功" in body and user in body)

        bad = "../evil"
        bad_data = urllib.parse.urlencode({"username": bad, "password": pwd})
        c = conn(); c.request("POST", "/register", bad_data,
                              {"Content-Type": "application/x-www-form-urlencoded"})
        r = c.getresponse(); body = r.read().decode(); c.close()
        escaped = os.path.join(web_server.USER_P12_DIR, "..", "evil.p12")
        check("非法用户名被拒(路径穿越)，未生成 p12",
              r.status == 200 and "用户名需以字母开头" in body
              and not os.path.exists(escaped) and web_server.STORE.get(bad) is None)

        c = conn(); c.request("POST", "/login", data,
                              {"Content-Type": "application/x-www-form-urlencoded"})
        r = c.getresponse(); r.read()
        setcookie = r.getheader("Set-Cookie"); loc = r.getheader("Location"); c.close()
        check("登录成功: 303 跳转并下发会话Cookie",
              r.status == 303 and loc == "/dashboard" and setcookie and "sid=" in setcookie)

        sid = setcookie.split(";")[0]
        c = conn(); c.request("GET", "/dashboard", headers={"Cookie": sid})
        r = c.getresponse(); body = r.read().decode(); c.close()
        check("会话有效: 仪表盘显示用户名与证书", r.status == 200 and user in body and "客户端证书" in body)

        bad = urllib.parse.urlencode({"username": user, "password": "WRONG"})
        c = conn(); c.request("POST", "/login", bad, {"Content-Type": "application/x-www-form-urlencoded"})
        r = c.getresponse(); r.read(); loc = r.getheader("Location"); c.close()
        check("错误口令被拒", r.status == 303 and "/login?e=" in loc)
    finally:
        httpd.shutdown()

    failed = sum(1 for _, ok in RESULTS if not ok)
    print(f"\n[test_web] {len(RESULTS)-failed} passed, {failed} failed")
    return failed


if __name__ == "__main__":
    sys.exit(1 if run() else 0)
