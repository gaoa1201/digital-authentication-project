"""聊天应用层协议：4 字节大端长度前缀 + UTF-8 JSON 负载。

消息类型：hello / welcome / chat / system / userlist / bye
"""
from __future__ import annotations

import json
import struct

_HEADER = struct.Struct(">I")
MAX_FRAME = 1 << 20  # 1 MiB 上限，防止恶意超长帧


def send_msg(sock, obj: dict) -> None:
    data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    sock.sendall(_HEADER.pack(len(data)) + data)


def _recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("连接已关闭")
        buf.extend(chunk)
    return bytes(buf)


def recv_msg(sock) -> dict:
    (length,) = _HEADER.unpack(_recv_exact(sock, 4))
    if length > MAX_FRAME:
        raise ValueError("帧超长，疑似攻击")
    return json.loads(_recv_exact(sock, length).decode("utf-8"))
