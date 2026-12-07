"""命令行聊天客户端（无界面）。

用途：
    * 自动化测试与演示脚本调用；
    * 在无图形界面的服务器上也能收发消息。
用法：
    python chat/chat_client_cli.py <用户名> <client_cert.pem> <client_key.pem>
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from chat.connection import ChatConnection


def main(argv):
    if len(argv) < 2:
        print("用法: chat_client_cli.py <用户名> [client_cert.pem client_key.pem]")
        return 1
    user = argv[1]
    cert = argv[2] if len(argv) > 2 else None
    key = argv[3] if len(argv) > 3 else None

    conn = ChatConnection(user, cert, key)
    conn.on_message = lambda m: print(f"\n[{m['ts']}] {m['from']}> {m['text']}")
    conn.on_system = lambda t: print(f"\n*系统* {t}")
    conn.on_userlist = lambda u: print(f"\n在线: {', '.join(u)}")
    conn.on_close = lambda: print("\n连接已断开")

    welcome = conn.connect()
    c = welcome["cipher"]
    print(f"已连接，登录为 {welcome['user']}")
    print(f"TLS: {c['version']} / {c['suite']} / {c['bits']} bit（会话密钥已协商）")
    print("输入 '@用户名 内容' 私聊，直接输入内容广播，'/quit' 退出")
    try:
        for line in sys.stdin:
            line = line.rstrip("\n")
            if not line:
                continue
            if line == "/quit":
                break
            if line.startswith("@") and " " in line:
                to, text = line[1:].split(" ", 1)
                conn.send_chat(text, to)
            else:
                conn.send_chat(line)
    except KeyboardInterrupt:
        pass
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
