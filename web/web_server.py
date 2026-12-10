"""HTTPS 安全门户（注册 / 登录 / PKI 管理 / 在线验证）。

仅使用标准库 http.server + ssl。服务器证书由本系统 CA 签发（浏览器据此做单向认证）。
注册时 CA 为用户签发客户端证书并打包 .p12 供下载，导入聊天客户端做双向认证。
运行： python web/web_server.py
"""
from __future__ import annotations

import html
import http.cookies
import os
import ssl
import sys
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from secauth import config, tls
from secauth import crypto_util as cu
from secauth.ca import ensure_ca_and_server, CertificateAuthority
from secauth.store import UserStore, UserExists
from cryptography import x509

USER_P12_DIR = os.path.join(config.CERT_DIR, "users")
os.makedirs(USER_P12_DIR, exist_ok=True)

CA: CertificateAuthority = ensure_ca_and_server()
STORE = UserStore()
SESSIONS: dict[str, str] = {}

CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0f172a;color:#e2e8f0;font-family:'Segoe UI','Microsoft YaHei UI',sans-serif;line-height:1.6}
.nav{background:#1e293b;padding:14px 32px;display:flex;align-items:center;gap:22px;border-bottom:1px solid #334155}
.nav a{color:#cbd5e1;text-decoration:none;font-size:14px}.nav a:hover{color:#38bdf8}
.brand{font-weight:700;color:#38bdf8;font-size:18px;margin-right:auto}
.wrap{max-width:860px;margin:36px auto;padding:0 20px}
.card{background:#1e293b;border:1px solid #334155;border-radius:14px;padding:28px 32px;margin-bottom:22px}
h1{font-size:26px;margin-bottom:6px}h2{font-size:18px;color:#38bdf8;margin-bottom:14px}
.sub{color:#94a3b8;margin-bottom:22px}
label{display:block;margin:14px 0 6px;color:#cbd5e1;font-size:14px}
input{width:100%;padding:11px 13px;background:#0b1220;border:1px solid #334155;border-radius:9px;color:#e2e8f0;font-size:15px}
.btn{display:inline-block;margin-top:20px;padding:12px 26px;background:#38bdf8;color:#06202a;border:none;border-radius:9px;font-size:15px;font-weight:700;cursor:pointer;text-decoration:none}
.btn:hover{background:#7dd3fc}.btn.ghost{background:transparent;border:1px solid #38bdf8;color:#38bdf8}
table{width:100%;border-collapse:collapse;margin-top:8px}
td,th{padding:9px 10px;border-bottom:1px solid #334155;text-align:left;font-size:13px;vertical-align:top}
th{color:#94a3b8;font-weight:600;width:34%}
.mono{font-family:Consolas,monospace;font-size:12px;color:#7dd3fc;word-break:break-all}
.ok{color:#34d399;font-weight:700}.bad{color:#f87171;font-weight:700}
.pill{display:inline-block;padding:3px 10px;border-radius:999px;background:#0b1220;border:1px solid #334155;font-size:12px;color:#38bdf8}
.flash{padding:12px 16px;border-radius:9px;margin-bottom:18px;font-size:14px}
.flash.err{background:#3b1316;border:1px solid #7f1d1d;color:#fca5a5}
.flash.ok{background:#0e2a22;border:1px solid #166534;color:#86efac}
"""


def page(title: str, body: str, user: str | None) -> bytes:
    nav_user = (f'<a href="/dashboard">仪表盘</a><a href="/logout">退出({html.escape(user)})</a>'
                if user else '<a href="/login">登录</a><a href="/register">注册</a>')
    doc = f"""<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)} · 安全认证系统</title><style>{CSS}</style></head><body>
<div class="nav"><span class="brand">🔐 安全认证系统</span>
<a href="/">首页</a><a href="/pki">PKI/CA</a><a href="/verify">证书验证</a>{nav_user}</div>
<div class="wrap">{body}</div></body></html>"""
    return doc.encode("utf-8")


def cert_table(cert: x509.Certificate) -> str:
    v = CA.verify(cert)
    status = (f'<span class="ok">✔ {html.escape(v["reason"])}</span>' if v["ok"]
              else f'<span class="bad">✘ {html.escape(v["reason"])}</span>')
    return f"""<table>
<tr><th>主体 (Subject)</th><td class="mono">{html.escape(cert.subject.rfc4514_string())}</td></tr>
<tr><th>签发者 (Issuer)</th><td class="mono">{html.escape(cert.issuer.rfc4514_string())}</td></tr>
<tr><th>序列号</th><td class="mono">{format(cert.serial_number,'x')}</td></tr>
<tr><th>有效期</th><td>{cert.not_valid_before_utc:%Y-%m-%d} ~ {cert.not_valid_after_utc:%Y-%m-%d}</td></tr>
<tr><th>SHA-256 指纹</th><td class="mono">{cu.fingerprint_sha256(cert)}</td></tr>
<tr><th>在线验证结果</th><td>{status}</td></tr></table>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "SecureAuthPortal/0.9"

    def _session_user(self) -> str | None:
        c = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
        sid = c["sid"].value if "sid" in c else None
        return SESSIONS.get(sid) if sid else None

    def _send(self, body, code=200, ctype="text/html; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or ()):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, loc, cookie=None):
        self.send_response(303)
        self.send_header("Location", loc)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def _tls_info(self) -> dict:
        try:
            c = self.connection.cipher()
            return {"version": c[1], "suite": c[0], "bits": c[2]}
        except Exception:
            return {"version": "?", "suite": "?", "bits": 0}

    def log_message(self, fmt, *args):
        print(f"[web] {self.address_string()} {fmt % args}", flush=True)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        path, qs = u.path, urllib.parse.parse_qs(u.query)
        user = self._session_user()
        if path == "/":
            self._send(self._home(user))
        elif path == "/register":
            self._send(self._register_form(user))
        elif path == "/login":
            self._send(self._login_form(user, qs.get("e", [""])[0]))
        elif path == "/logout":
            self._redirect("/", cookie="sid=; Max-Age=0; Path=/")
        elif path == "/dashboard":
            self._dashboard(user)
        elif path == "/pki":
            self._pki(user)
        elif path == "/verify":
            self._verify(user)
        elif path == "/download":
            self._download(qs, user)
        else:
            self._send(page("404", '<div class="card"><h1>404</h1></div>', user), code=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8"))
        path = urllib.parse.urlparse(self.path).path
        if path == "/register":
            self._do_register(form)
        elif path == "/login":
            self._do_login(form)
        else:
            self._send(page("404", "<div class='card'>404</div>", None), code=404)

    def _home(self, user):
        tlsi = self._tls_info()
        body = f"""
<div class="card"><h1>基于 PKI / SSL-TLS 的安全认证系统</h1>
<p class="sub">注册即由自建 CA 签发数字证书 · 登录走 TLS 加密信道 · 聊天采用双向证书认证</p>
<p>当前与本站的连接：<span class="pill">{tlsi['version']} · {tlsi['suite']} · {tlsi['bits']} bit</span>
该连接使用了由本系统 CA 签发的服务器证书，浏览器已对服务器完成<b>单向身份认证</b>。</p>
<p style="margin-top:18px"><a class="btn" href="/register">注册并领取证书</a>
<a class="btn ghost" href="/login" style="margin-left:10px">登录</a></p></div>
<div class="card"><h2>系统能力</h2><table>
<tr><th>CA / PKI</th><td>自建根 CA，签发服务器证书与用户证书，支持在线验证</td></tr>
<tr><th>单向认证</th><td>浏览器/客户端用 CA 根证书校验服务器证书（本页 HTTPS 即是）</td></tr>
<tr><th>双向认证</th><td>聊天服务器要求客户端出示 CA 签发的证书，从 CN 绑定可信身份</td></tr>
<tr><th>会话密钥</th><td>TLS1.2+ 握手 (ECDHE) 协商会话密钥，用于对称加密通信</td></tr>
<tr><th>即时通讯</th><td>C/S 多用户加密聊天（Tkinter 客户端 + Socket/TLS 服务器）</td></tr>
</table></div>"""
        return page("首页", body, user)

    def _register_form(self, user, flash=""):
        body = f"""{flash}<div class="card"><h1>注册</h1>
<p class="sub">提交后，CA 将为你签发客户端证书并打包为 .p12（用你的口令加密）。</p>
<form method="post" action="/register">
<label>用户名（将作为证书 CN）</label><input name="username" required>
<label>口令（同时用于加密 .p12 身份文件）</label><input name="password" type="password" required minlength="6">
<button class="btn" type="submit">注册并签发证书</button></form></div>"""
        return page("注册", body, user)

    def _login_form(self, user, err=""):
        flash = f'<div class="flash err">{html.escape(err)}</div>' if err else ""
        body = f"""{flash}<div class="card"><h1>登录</h1>
<p class="sub">口令在 TLS 加密信道中传输；服务器身份已由证书完成单向认证。</p>
<form method="post" action="/login">
<label>用户名</label><input name="username" required>
<label>口令</label><input name="password" type="password" required>
<button class="btn" type="submit">登录</button></form></div>"""
        return page("登录", body, user)

    def _do_register(self, form):
        username = form.get("username", [""])[0].strip()
        password = form.get("password", [""])[0]
        if not username or len(password) < 6:
            self._send(self._register_form(None,
                '<div class="flash err">用户名不能为空，口令至少 6 位</div>'))
            return
        try:
            username = cu.validate_username(username)
        except ValueError as e:
            self._send(self._register_form(
                None, f'<div class="flash err">{html.escape(str(e))}</div>'))
            return
        try:
            key, cert = CA.issue_user_cert(username)
            STORE.register(username, password, cert)
            p12 = cu.build_pkcs12(username, key, cert, CA.cert, password)
            with open(os.path.join(USER_P12_DIR, f"{username}.p12"), "wb") as f:
                f.write(p12)
        except UserExists:
            self._send(self._register_form(None,
                f'<div class="flash err">用户 {html.escape(username)} 已存在</div>'))
            return
        body = f"""<div class="flash ok">注册成功！CA 已为 <b>{html.escape(username)}</b> 签发客户端证书。</div>
<div class="card"><h1>你的数字证书</h1>{cert_table(cert)}
<p style="margin-top:20px">
<a class="btn" href="/download?type=p12&user={urllib.parse.quote(username)}">⬇ 下载身份文件 (.p12)</a>
<a class="btn ghost" href="/download?type=ca" style="margin-left:10px">⬇ 下载 CA 根证书</a></p>
<p class="sub" style="margin-top:14px">用登录口令解密 .p12，导入 Tkinter 聊天客户端即可双向认证登录。</p>
<p><a href="/login">前往登录 →</a></p></div>"""
        self._send(page("注册成功", body, None))

    def _do_login(self, form):
        username = form.get("username", [""])[0].strip()
        password = form.get("password", [""])[0]
        if STORE.check_password(username, password):
            sid = uuid.uuid4().hex
            SESSIONS[sid] = username
            self._redirect("/dashboard", cookie=f"sid={sid}; Path=/; HttpOnly; Secure")
        else:
            self._redirect("/login?e=" + urllib.parse.quote("用户名或口令错误"))

    def _dashboard(self, user):
        if not user:
            self._redirect("/login?e=" + urllib.parse.quote("请先登录"))
            return
        cert = STORE.get_cert(user)
        tlsi = self._tls_info()
        rec = STORE.get(user)
        body = f"""<div class="card"><h1>欢迎，{html.escape(user)}</h1>
<p class="sub">注册时间 {html.escape(rec['created_at'][:19])}</p>
<h2>本次会话 (TLS)</h2>
<p>协议 <span class="pill">{tlsi['version']}</span> 套件 <span class="pill">{tlsi['suite']}</span>
会话密钥 <span class="pill">{tlsi['bits']} bit</span></p></div>
<div class="card"><h2>我的客户端证书</h2>{cert_table(cert)}
<p style="margin-top:16px"><a class="btn" href="/download?type=p12&user={urllib.parse.quote(user)}">⬇ 重新下载 .p12</a></p></div>
<div class="card"><h2>在线用户</h2><table><tr><th>用户名</th><th>证书序列号</th></tr>
{''.join(f"<tr><td>{html.escape(x['username'])}</td><td class='mono'>{x['serial']}</td></tr>" for x in STORE.list_users())}
</table></div>"""
        self._send(page("仪表盘", body, user))

    def _pki(self, user):
        with open(config.SERVER_CERT, "rb") as f:
            srv = x509.load_pem_x509_certificate(f.read())
        body = f"""<div class="card"><h1>PKI / CA 信息</h1>
<p class="sub">信任链：根 CA → 服务器证书 / 用户证书。</p>
<h2>① 根 CA 证书（信任锚）</h2>{cert_table(CA.cert)}</div>
<div class="card"><h2>② 服务器证书</h2>{cert_table(srv)}</div>
<div class="card"><h2>导入根 CA</h2>
<p>把根 CA 导入系统/浏览器信任库后，本站 HTTPS 将不再告警。</p>
<a class="btn" href="/download?type=ca">⬇ 下载 CA 根证书 (PEM)</a></div>"""
        self._send(page("PKI/CA", body, user))

    def _verify(self, user):
        if not user:
            self._redirect("/login?e=" + urllib.parse.quote("请先登录"))
            return
        cert = STORE.get_cert(user)
        v = CA.verify(cert)
        rows = "".join(f"<tr><th>{html.escape(k)}</th><td class='mono'>{html.escape(str(val))}</td></tr>"
                       for k, val in v.items())
        verdict = ('<div class="flash ok">该证书通过 CA 在线验证</div>' if v["ok"]
                   else f'<div class="flash err">验证未通过：{html.escape(v["reason"])}</div>')
        body = f"""{verdict}<div class="card"><h1>在线证书验证</h1>
<p class="sub">CA 依次检查：签名是否本 CA 签发 · 有效期 · 是否在吊销列表(CRL)中。</p>
<table>{rows}</table></div>"""
        self._send(page("证书验证", body, user))

    def _download(self, qs, user):
        typ = qs.get("type", [""])[0]
        if typ == "ca":
            with open(config.CA_CERT, "rb") as f:
                data = f.read()
            self._send(data, ctype="application/x-pem-file",
                       extra=(("Content-Disposition", 'attachment; filename="ca.cert.pem"'),))
        elif typ == "p12":
            target = qs.get("user", [""])[0]
            path = os.path.join(USER_P12_DIR, f"{target}.p12")
            if not os.path.exists(path):
                self._send(page("404", "<div class='card'>找不到该身份文件</div>", user), code=404)
                return
            with open(path, "rb") as f:
                data = f.read()
            self._send(data, ctype="application/x-pkcs12",
                       extra=(("Content-Disposition", f'attachment; filename="{target}.p12"'),))
        else:
            self._send(page("400", "<div class='card'>参数错误</div>", user), code=400)


def main():
    httpd = ThreadingHTTPServer((config.WEB_HOST, config.WEB_PORT), Handler)
    httpd.socket = tls.server_context(mutual_tls=False).wrap_socket(httpd.socket, server_side=True)
    print(f"[web] HTTPS 门户已启动： https://{config.WEB_HOST}:{config.WEB_PORT}", flush=True)
    print("[web] 首次访问浏览器会提示证书不受信任——导入 certs/ca.cert.pem 即可消除。", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[web] 关闭")


if __name__ == "__main__":
    main()
