"""一键启动脚本。

两种模式：
  python start_all.py            启动 Web 门户 + 聊天服务器，并打开浏览器
                                 （真实流程：自己在网页注册、下载 .p12、再开客户端）
  python start_all.py --demo     一键演示：自动创建 demo_a / demo_b 两个身份，
                                 启动聊天服务器，并自动登录两个图形客户端互聊

每个服务都在独立的控制台窗口中运行，方便查看日志。关闭窗口即停止对应服务。
"""
import os
import subprocess
import sys
import time
import webbrowser

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

from secauth import config
from secauth import crypto_util as cu
from secauth.ca import ensure_ca_and_server
from secauth.store import UserStore

PY = sys.executable
NEW_CONSOLE = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)  # Windows 下独立窗口

DEMO_DIR = os.path.join(ROOT, "demo_identities")
DEMO_PWD = "demo1234"


def spawn(args, title=None):
    """在新控制台窗口启动一个子进程（Windows）。"""
    cmd = [PY, "-X", "utf8"] + args
    if os.name == "nt":
        return subprocess.Popen(cmd, cwd=ROOT, creationflags=NEW_CONSOLE)
    return subprocess.Popen(cmd, cwd=ROOT)


def seed_demo_users():
    """创建 demo_a / demo_b，签发证书并导出 .p12 到 demo_identities/。
    调用前应确保这两个用户名在库中不存在（见 main）。"""
    os.makedirs(DEMO_DIR, exist_ok=True)
    ca = ensure_ca_and_server()
    store = UserStore()
    paths = {}
    for u in ("demo_a", "demo_b"):
        key, cert = ca.issue_user_cert(u)
        store.register(u, DEMO_PWD, cert)
        p12 = cu.build_pkcs12(u, key, cert, ca.cert, DEMO_PWD)
        p = os.path.join(DEMO_DIR, f"{u}.p12")
        with open(p, "wb") as f:
            f.write(p12)
        paths[u] = p
    return paths, store


def main():
    demo = "--demo" in sys.argv
    print("初始化 CA / 服务器证书 ...")
    ensure_ca_and_server()

    if demo:
        print("创建演示身份 demo_a / demo_b（口令 demo1234）...")
        # 演示模式下，已存在的同名用户会与新签发证书不匹配，先清一下这两个
        store = UserStore()
        data = store._read()
        for u in ("demo_a", "demo_b"):
            data.pop(u, None)
        store._write(data)
        paths, _ = seed_demo_users()

        print("启动聊天服务器（双向认证）...")
        spawn(["chat/chat_server.py"], "聊天服务器")
        time.sleep(1.5)

        print("自动登录两个图形客户端 ...")
        for u in ("demo_a", "demo_b"):
            spawn([
                "chat/chat_client_gui.py",
                "--user", u, "--p12", paths[u],
                "--password", DEMO_PWD, "--autologin",
            ], u)
            time.sleep(0.8)
        print("\n完成！两个聊天窗口已自动登录，可直接互发消息。")
        print("（选中对方用户名=私聊，不选=广播）")
    else:
        print("启动 Web 门户（HTTPS 8443）...")
        spawn(["web/web_server.py"], "Web门户")
        print("启动聊天服务器（TLS 4422，双向认证）...")
        spawn(["chat/chat_server.py"], "聊天服务器")
        time.sleep(1.5)
        url = f"https://{config.WEB_HOST}:{config.WEB_PORT}"
        print(f"打开浏览器：{url}")
        try:
            webbrowser.open(url)
        except Exception:
            pass
        print("\n下一步：")
        print(f"  1) 在浏览器 {url} 注册账号，下载 .p12 身份文件；")
        print("  2) 运行  python chat/chat_client_gui.py  登录聊天（可开多个窗口）。")
        print("  （或直接运行  python start_all.py --demo  看自动互聊演示）")


if __name__ == "__main__":
    main()
