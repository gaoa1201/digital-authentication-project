"""Preflight and supervised local launch. Ctrl+C stops all child processes."""
import argparse
import http.client
import os
import socket
import subprocess
import sys
import ssl
import time
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent

def main():
    parser=argparse.ArgumentParser(description='SecureAuth 2.0 一键启动')
    parser.add_argument('--demo',action='store_true',help='使用独立演示数据与公开演示账号')
    parser.add_argument('--no-browser',action='store_true')
    parser.add_argument('--no-clients',action='store_true')
    parser.add_argument('--duration',type=float,default=0,help='自动退出秒数（自检用）')
    args=parser.parse_args()
    if args.demo:
        os.environ['SECUREAUTH_DEMO']='1'
        os.environ.setdefault('SECUREAUTH_HOME',str(ROOT/'runtime-demo'))
    import cryptography
    import tkinter
    from secauth import config, crypto_util as cu
    from secauth.ca import ensure_ca_and_server
    from secauth.store import UserStore
    for host,port in ((config.WEB_HOST,config.WEB_PORT),(config.CHAT_HOST,config.CHAT_PORT)):
        with socket.socket() as probe:
            try:probe.bind((host,port))
            except OSError as exc:raise SystemExit(f'端口 {host}:{port} 无法使用，请先关闭占用服务：{exc}')
    ca=ensure_ca_and_server()
    server_cert=cryptography.x509.load_pem_x509_certificate(Path(config.SERVER_CERT).read_bytes())
    if not ca.verify(server_cert)['ok']:raise SystemExit('服务器证书无效，请备份后人工更新')
    store=UserStore()
    identities={}
    if args.demo:
        directory=Path(config.HOME)/'demo_identities';directory.mkdir(exist_ok=True)
        for user in ('demo_a','demo_b'):
            if not store.exists(user):
                key,cert=ca.issue_user_cert(user)
                bundle=cu.build_pkcs12(user,key,cert,ca.cert,'demo1234')
                store.register(user,'demo1234',cert,bundle)
            if not store.check_password(user,'demo1234') or not ca.verify(store.get_cert(user))['ok']:
                raise SystemExit('演示身份已变更；请显式指定新的 SECUREAUTH_HOME，不会覆盖旧演示数据')
            path=directory/(user+'.p12');path.write_bytes(store.get_p12(user));identities[user]=path
    print('自检通过 · Python '+sys.version.split()[0]+' · cryptography '+cryptography.__version__)
    print('运行数据：'+config.HOME)
    print('门户：https://'+config.WEB_HOST+':'+str(config.WEB_PORT))
    print('按 Ctrl+C 停止本轮全部服务与客户端。')
    children=[]
    def spawn(script,*extra,env=None):
        process=subprocess.Popen([sys.executable,'-X','utf8',str(ROOT/script),*extra],cwd=ROOT,env=env)
        children.append(process)
        return process
    try:
        services=[spawn('web/web_server.py'),spawn('chat/chat_server.py')]
        # Wait for listening sockets, but fail early if a service exits.
        deadline=time.monotonic()+15
        ready=False
        while time.monotonic()<deadline:
            if any(p.poll() is not None for p in services):raise RuntimeError('服务启动失败，请查看上方错误')
            try:
                context=ssl.create_default_context(cafile=config.CA_CERT)
                portal=http.client.HTTPSConnection(config.WEB_HOST,config.WEB_PORT,context=context,timeout=1)
                try:
                    portal.request('GET','/health')
                    response=portal.getresponse();response.read()
                    if response.status!=200:raise OSError('门户健康检查未通过')
                finally:portal.close()
                with socket.create_connection((config.CHAT_HOST,config.CHAT_PORT),timeout=.2):pass
                ready=True;break
            except OSError:time.sleep(.15)
        if not ready:raise RuntimeError('服务启动超时')
        if not args.no_browser:webbrowser.open(f'https://{config.WEB_HOST}:{config.WEB_PORT}')
        if args.demo and not args.no_clients:
            for user,path in identities.items():
                env=dict(os.environ,SECUREAUTH_CLIENT_PASSWORD='demo1234')
                spawn('chat/chat_client_gui.py','--user',user,'--p12',str(path),'--autologin',env=env)
        started=time.monotonic()
        while not args.duration or time.monotonic()-started < args.duration:
            if any(p.poll() is not None for p in services):raise RuntimeError('服务已异常退出')
            time.sleep(.2)
    except KeyboardInterrupt:
        print('\n停止本轮子进程…')
    finally:
        for process in reversed(children):
            if process.poll() is None:process.terminate()
        for process in children:
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.wait()
    return 0

if __name__=='__main__':
    sys.exit(main())
