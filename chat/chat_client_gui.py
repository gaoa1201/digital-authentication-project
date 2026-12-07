"""类 QQ 图形聊天客户端 (Tkinter)。

登录区：选择 .p12 身份文件 + 口令；聊天区：消息列表 + 在线用户 + 发送框；
顶栏显示协商出的 TLS 版本 / 加密套件 / 会话密钥位数。
用法： python chat/chat_client_gui.py
"""
from __future__ import annotations

import os
import queue
import sys
import tempfile
import tkinter as tk
from tkinter import filedialog, messagebox

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from chat.connection import ChatConnection

from cryptography.hazmat.primitives.serialization import pkcs12, Encoding, PrivateFormat, NoEncryption

BG = "#0f172a"; CARD = "#1e293b"; ACCENT = "#38bdf8"; TEXT = "#e2e8f0"; SUB = "#94a3b8"


class ChatApp(tk.Tk):
    def __init__(self, prefill_user="", prefill_p12="", prefill_pwd="", autologin=False):
        super().__init__()
        self.title("安全认证聊天系统 — SecureAuth Chat")
        self.geometry("820x600")
        self.configure(bg=BG)
        self.conn: ChatConnection | None = None
        self._tmpfiles: list[str] = []
        self._build_login()
        if prefill_user:
            self.e_user.insert(0, prefill_user)
        if prefill_p12:
            self.e_p12.insert(0, prefill_p12)
        if prefill_pwd:
            self.e_pwd.insert(0, prefill_pwd)
        if autologin and prefill_user and prefill_p12:
            self.title(f"SecureAuth Chat — {prefill_user}")
            self.after(400, self._do_login)

    def _build_login(self):
        self.login = tk.Frame(self, bg=BG)
        self.login.pack(fill="both", expand=True)
        box = tk.Frame(self.login, bg=CARD, padx=36, pady=30)
        box.place(relx=0.5, rely=0.5, anchor="center")
        tk.Label(box, text="🔐 安全认证聊天", font=("Microsoft YaHei UI", 20, "bold"),
                 bg=CARD, fg=TEXT).grid(row=0, column=0, columnspan=3, pady=(0, 4))
        tk.Label(box, text="基于 PKI / TLS 双向认证的加密即时通讯",
                 font=("Microsoft YaHei UI", 10), bg=CARD, fg=SUB).grid(
            row=1, column=0, columnspan=3, pady=(0, 20))
        tk.Label(box, text="用户名", bg=CARD, fg=TEXT).grid(row=2, column=0, sticky="e", pady=6, padx=6)
        self.e_user = tk.Entry(box, width=28); self.e_user.grid(row=2, column=1, columnspan=2, pady=6)
        tk.Label(box, text="身份文件(.p12)", bg=CARD, fg=TEXT).grid(row=3, column=0, sticky="e", pady=6, padx=6)
        self.e_p12 = tk.Entry(box, width=20); self.e_p12.grid(row=3, column=1, pady=6)
        tk.Button(box, text="浏览", command=self._pick_p12).grid(row=3, column=2, padx=4)
        tk.Label(box, text="口令", bg=CARD, fg=TEXT).grid(row=4, column=0, sticky="e", pady=6, padx=6)
        self.e_pwd = tk.Entry(box, width=28, show="•"); self.e_pwd.grid(row=4, column=1, columnspan=2, pady=6)
        tk.Button(box, text="登 录", bg=ACCENT, fg="#06202a", relief="flat",
                  font=("Microsoft YaHei UI", 12, "bold"), width=24,
                  command=self._do_login).grid(row=5, column=0, columnspan=3, pady=(20, 4))
        tk.Label(box, text="提示：先在 Web 门户 (https://127.0.0.1:8443) 注册并下载 .p12",
                 font=("Microsoft YaHei UI", 8), bg=CARD, fg=SUB).grid(row=6, column=0, columnspan=3)

    def _pick_p12(self):
        p = filedialog.askopenfilename(filetypes=[("PKCS#12", "*.p12 *.pfx"), ("All", "*.*")])
        if p:
            self.e_p12.delete(0, "end"); self.e_p12.insert(0, p)
            base = os.path.basename(p)
            if "." in base and not self.e_user.get():
                self.e_user.insert(0, base.split(".")[0])

    def _p12_to_pem(self, p12_path: str, password: str):
        with open(p12_path, "rb") as f:
            key, cert, _ = pkcs12.load_key_and_certificates(f.read(), password.encode())
        cert_fd, cert_path = tempfile.mkstemp(suffix=".pem"); os.close(cert_fd)
        key_fd, key_path = tempfile.mkstemp(suffix=".pem"); os.close(key_fd)
        with open(cert_path, "wb") as f:
            f.write(cert.public_bytes(Encoding.PEM))
        with open(key_path, "wb") as f:
            f.write(key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption()))
        self._tmpfiles += [cert_path, key_path]
        return cert_path, key_path

    def _do_login(self):
        user = self.e_user.get().strip(); p12 = self.e_p12.get().strip(); pwd = self.e_pwd.get()
        if not (user and p12):
            messagebox.showwarning("提示", "请填写用户名并选择 .p12 身份文件")
            return
        try:
            cert_path, key_path = self._p12_to_pem(p12, pwd)
            self.conn = ChatConnection(user, cert_path, key_path)
            self._q = queue.Queue()
            self.conn.on_message = lambda m: self._q.put(("chat", m))
            self.conn.on_userlist = lambda u: self._q.put(("users", u))
            self.conn.on_system = lambda t: self._q.put(("sys", t))
            self.conn.on_close = lambda: self._q.put(("close", None))
            welcome = self.conn.connect()
        except Exception as e:
            messagebox.showerror("登录失败", f"{e}")
            return
        self.login.destroy()
        self._build_chat(welcome)

    def _build_chat(self, welcome):
        c = welcome["cipher"]
        bar = tk.Frame(self, bg=CARD, height=38); bar.pack(fill="x")
        tk.Label(bar, text=f"  {self.conn.username}", bg=CARD, fg=ACCENT,
                 font=("Microsoft YaHei UI", 11, "bold")).pack(side="left")
        mode = "双向认证" if welcome.get("mutual_tls") else "单向认证"
        tk.Label(bar, text=f"🔒 {c['version']} · {c['suite']} · {c['bits']}bit · {mode}",
                 bg=CARD, fg=SUB, font=("Consolas", 9)).pack(side="right", padx=10)

        body = tk.Frame(self, bg=BG); body.pack(fill="both", expand=True)
        left = tk.Frame(body, bg=CARD, width=170); left.pack(side="left", fill="y")
        left.pack_propagate(False)
        tk.Label(left, text="在线用户", bg=CARD, fg=TEXT,
                 font=("Microsoft YaHei UI", 10, "bold")).pack(pady=8)
        self.lst_users = tk.Listbox(left, bg="#0b1220", fg=TEXT, relief="flat",
                                    highlightthickness=0, selectbackground=ACCENT)
        self.lst_users.pack(fill="both", expand=True, padx=8, pady=4)
        tk.Label(left, text="（选中=私聊，不选=广播）", bg=CARD, fg=SUB,
                 font=("Microsoft YaHei UI", 8)).pack(pady=4)

        right = tk.Frame(body, bg=BG); right.pack(side="left", fill="both", expand=True)
        self.txt = tk.Text(right, bg="#0b1220", fg=TEXT, relief="flat", wrap="word",
                           state="disabled", font=("Microsoft YaHei UI", 11))
        self.txt.pack(fill="both", expand=True, padx=8, pady=8)
        self.txt.tag_config("me", foreground=ACCENT)
        self.txt.tag_config("sys", foreground="#f59e0b")
        self.txt.tag_config("peer", foreground=TEXT)

        entry = tk.Frame(right, bg=BG); entry.pack(fill="x", padx=8, pady=(0, 8))
        self.e_msg = tk.Entry(entry, font=("Microsoft YaHei UI", 11))
        self.e_msg.pack(side="left", fill="x", expand=True, ipady=5)
        self.e_msg.bind("<Return>", lambda e: self._send())
        tk.Button(entry, text="发送", bg=ACCENT, fg="#06202a", relief="flat",
                  font=("Microsoft YaHei UI", 10, "bold"), command=self._send).pack(side="left", padx=6)

        self._system(f"已建立安全信道，会话密钥由 {c['version']} 握手协商完成")
        self.protocol("WM_DELETE_WINDOW", self._quit)
        self._pump()

    def _pump(self):
        try:
            while True:
                kind, data = self._q.get_nowait()
                if kind == "chat":
                    self._recv(data)
                elif kind == "users":
                    self._set_users(data)
                elif kind == "sys":
                    self._system(data)
                elif kind == "close":
                    self._system("与服务器的连接已断开")
        except queue.Empty:
            pass
        self.after(80, self._pump)

    def _append(self, text, tag="peer"):
        self.txt.config(state="normal")
        self.txt.insert("end", text + "\n", tag)
        self.txt.see("end")
        self.txt.config(state="disabled")

    def _recv(self, m):
        who = "我" if m["from"] == self.conn.username else m["from"]
        scope = f" -> {m['to']}" if m.get("to") else ""
        tag = "me" if m["from"] == self.conn.username else "peer"
        self._append(f"[{m['ts']}] {who}{scope}: {m['text']}", tag)

    def _system(self, t):
        self._append(f"*系统* {t}", "sys")

    def _set_users(self, users):
        self.lst_users.delete(0, "end")
        for u in users:
            self.lst_users.insert("end", u)

    def _send(self):
        text = self.e_msg.get().strip()
        if not text:
            return
        sel = self.lst_users.curselection()
        to = ""
        if sel:
            cand = self.lst_users.get(sel[0])
            if cand != self.conn.username:
                to = cand
        try:
            self.conn.send_chat(text, to)
        except Exception as e:
            self._system(f"发送失败：{e}")
        self.e_msg.delete(0, "end")

    def _quit(self):
        try:
            if self.conn:
                self.conn.close()
        finally:
            for f in self._tmpfiles:
                try:
                    os.remove(f)
                except Exception:
                    pass
            self.destroy()


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--user", default=""); ap.add_argument("--p12", default="")
    ap.add_argument("--password", default=""); ap.add_argument("--autologin", action="store_true")
    a = ap.parse_args()
    ChatApp(a.user, a.p12, a.password, a.autologin).mainloop()
