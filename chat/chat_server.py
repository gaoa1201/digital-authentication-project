"""C/S 加密聊天服务器（类 QQ）。

* 基于 TLS 的安全信道，会话密钥由 TLS 握手 (ECDHE) 协商；
* 双向认证：要求客户端出示本 CA 签发的证书，从证书 CN 提取可信身份；
* 多用户管理：在线用户表，支持广播与点对点转发。

运行： python chat/chat_server.py   （--one-way 为单向认证模式）
"""
from __future__ import annotations

import os
import socket
import ssl
import sys
import threading
import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from secauth import config, tls, protocol
from secauth.ca import ensure_ca_and_server, CertificateAuthority
from secauth.store import UserStore
from cryptography import x509
from cryptography.x509.oid import NameOID


class ChatServer:
    def __init__(self, mutual_tls: bool = True, host: str = config.CHAT_HOST,
                 port: int = config.CHAT_PORT):
        self.mutual_tls = mutual_tls
        self.host = host
        self.port = port
        self.ca: CertificateAuthority = ensure_ca_and_server()
        self.store = UserStore()
        self.ctx = tls.server_context(mutual_tls=mutual_tls)
        self.clients: dict[str, ssl.SSLSocket] = {}
        self.lock = threading.Lock()
        self._log_lock = threading.Lock()
        self._raw = None
        self._stopped = False

    def log(self, msg: str) -> None:
        line = f"[{datetime.datetime.now():%H:%M:%S}] {msg}"
        with self._log_lock:
            print(line, flush=True)

    @staticmethod
    def _cn_from_cert(der_cert: bytes) -> str | None:
        cert = x509.load_der_x509_certificate(der_cert)
        attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        return attrs[0].value if attrs else None

    def _broadcast_userlist(self) -> None:
        with self.lock:
            users = list(self.clients.keys())
            targets = list(self.clients.items())
        for _, sock in targets:
            try:
                protocol.send_msg(sock, {"type": "userlist", "users": users})
            except Exception:
                pass

    def _send_to(self, user: str, obj: dict) -> bool:
        with self.lock:
            sock = self.clients.get(user)
        if not sock:
            return False
        try:
            protocol.send_msg(sock, obj)
            return True
        except Exception:
            return False

    def handle(self, ssl_sock: ssl.SSLSocket, addr) -> None:
        user = None
        try:
            cipher = ssl_sock.cipher()
            verified_cn = None
            if self.mutual_tls:
                der = ssl_sock.getpeercert(binary_form=True)
                if der:
                    verified_cn = self._cn_from_cert(der)

            hello = protocol.recv_msg(ssl_sock)
            if hello.get("type") != "hello":
                return
            claimed = hello.get("user", "")

            if self.mutual_tls:
                if verified_cn is None:
                    protocol.send_msg(ssl_sock, {"type": "system", "text": "未提供客户端证书，拒绝接入"})
                    return
                if claimed != verified_cn:
                    protocol.send_msg(ssl_sock,
                        {"type": "system", "text": f"身份不一致：证书CN={verified_cn} 声明={claimed}"})
                    self.log(f"拒绝 {addr}：证书CN与声明不符")
                    return
                user = verified_cn
                if not self.store.exists(user):
                    protocol.send_msg(ssl_sock, {"type": "system", "text": "该证书对应用户未注册"})
                    return
            else:
                user = claimed or f"anon-{addr[1]}"

            with self.lock:
                if user in self.clients:
                    protocol.send_msg(ssl_sock, {"type": "system", "text": "该用户已在线"})
                    return
                self.clients[user] = ssl_sock

            protocol.send_msg(ssl_sock, {
                "type": "welcome", "user": user,
                "cipher": {"suite": cipher[0], "version": cipher[1], "bits": cipher[2]},
                "mutual_tls": self.mutual_tls,
            })
            self.log(f"{user} 上线  来自 {addr}  加密套件={cipher[0]}/{cipher[1]}")
            self._broadcast_userlist()
            self._relay_loop(user, ssl_sock)
        except (ssl.SSLError, ConnectionError, ValueError) as e:
            self.log(f"连接 {addr} 异常：{e}")
        finally:
            if user:
                with self.lock:
                    if self.clients.get(user) is ssl_sock:
                        del self.clients[user]
                self.log(f"{user} 下线")
                self._broadcast_userlist()
            try:
                ssl_sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            ssl_sock.close()

    def _relay_loop(self, user: str, ssl_sock: ssl.SSLSocket) -> None:
        while True:
            msg = protocol.recv_msg(ssl_sock)
            mtype = msg.get("type")
            if mtype == "bye":
                break
            if mtype != "chat":
                continue
            out = {
                "type": "chat", "from": user, "to": msg.get("to", ""),
                "text": msg.get("text", ""),
                "ts": datetime.datetime.now().strftime("%H:%M:%S"),
            }
            to = out["to"]
            if to:
                if not self._send_to(to, out):
                    protocol.send_msg(ssl_sock, {"type": "system", "text": f"用户 {to} 不在线"})
                else:
                    protocol.send_msg(ssl_sock, out)
            else:
                with self.lock:
                    targets = list(self.clients.items())
                for _, s in targets:
                    try:
                        protocol.send_msg(s, out)
                    except Exception:
                        pass

    def serve_forever(self) -> None:
        bind = (self.host, self.port)
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw.bind(bind)
        raw.listen(16)
        self._raw = raw
        mode = "双向认证(mutual TLS)" if self.mutual_tls else "单向认证"
        self.log(f"聊天服务器已启动 {bind}  模式={mode}")
        self.log("等待客户端连接 ...")
        try:
            while not self._stopped:
                conn, addr = raw.accept()
                try:
                    ssl_sock = self.ctx.wrap_socket(conn, server_side=True)
                except ssl.SSLError as e:
                    self.log(f"TLS 握手失败 {addr}：{e}")
                    conn.close()
                    continue
                threading.Thread(target=self.handle, args=(ssl_sock, addr), daemon=True).start()
        except KeyboardInterrupt:
            self.log("服务器关闭")
        except OSError:
            pass
        finally:
            raw.close()

    def stop(self) -> None:
        self._stopped = True
        try:
            if self._raw:
                self._raw.close()
        except Exception:
            pass


if __name__ == "__main__":
    mutual = "--one-way" not in sys.argv
    ChatServer(mutual_tls=mutual).serve_forever()
