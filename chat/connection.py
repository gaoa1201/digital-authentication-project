"""聊天客户端连接封装（GUI 与 CLI 共用）。

建立 TLS 连接 -> 出示客户端证书（双向认证）-> hello 握手 -> 收发消息。
界面层注册回调：on_message / on_userlist / on_system / on_close。
"""
from __future__ import annotations

import os
import socket
import ssl
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from secauth import config, tls, protocol


class ChatConnection:
    def __init__(self, username, client_cert=None, client_key=None,
                 host=config.CHAT_HOST, port=config.CHAT_PORT):
        self.username = username
        self.client_cert = client_cert
        self.client_key = client_key
        self.host, self.port = host, port
        self.sock: ssl.SSLSocket | None = None
        self.cipher = None
        self.on_message = None
        self.on_userlist = None
        self.on_system = None
        self.on_close = None
        self._reader = None
        self._running = False

    def connect(self) -> dict:
        ctx = tls.client_context(self.client_cert, self.client_key, check_hostname=True)
        raw = socket.create_connection((self.host, self.port), timeout=10)
        self.sock = ctx.wrap_socket(raw, server_hostname="localhost")
        self.cipher = self.sock.cipher()
        protocol.send_msg(self.sock, {"type": "hello", "user": self.username})
        welcome = protocol.recv_msg(self.sock)
        if welcome.get("type") != "welcome":
            raise ConnectionError(welcome.get("text", "服务器拒绝连接"))
        # 登录完成：取消 create_connection(timeout=10) 留在 socket 上的读超时，
        # 否则 _read_loop 空闲 10 秒就会抛 TimeoutError 并被当作连接断开。
        self.sock.settimeout(None)
        self._running = True
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()
        return welcome

    def _read_loop(self) -> None:
        try:
            while self._running:
                msg = protocol.recv_msg(self.sock)
                t = msg.get("type")
                if t == "chat" and self.on_message:
                    self.on_message(msg)
                elif t == "userlist" and self.on_userlist:
                    self.on_userlist(msg.get("users", []))
                elif t == "system" and self.on_system:
                    self.on_system(msg.get("text", ""))
        except Exception:
            pass
        finally:
            self._running = False
            if self.on_close:
                self.on_close()

    def send_chat(self, text: str, to: str = "") -> None:
        protocol.send_msg(self.sock, {"type": "chat", "to": to, "text": text})

    def close(self) -> None:
        self._running = False
        try:
            if self.sock:
                protocol.send_msg(self.sock, {"type": "bye"})
                self.sock.close()
        except Exception:
            pass
