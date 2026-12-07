# 基于 PKI / SSL-TLS 的安全认证聊天系统（初版）

> 课程《数字认证实验》工程实践 —— 任务 2.1：PKI / SSL-TLS、即时通讯加密

一个小型"安全认证系统"：**自建 CA 签发证书 → HTTPS 门户注册/登录（单向认证）
→ C/S 加密聊天（双向证书认证 + 会话密钥协商 + 多用户）**。仅依赖 Python
标准库与 `cryptography`，客户端与服务器分离，可在 Windows/Linux/macOS 运行。

> 说明：本版本为**初版**，实现了核心的认证与加密聊天流程，供小组成员先行了解结构；
> 后续将在此基础上继续完善（如消息签名、文件传输、证书吊销管理等）。

## 功能与实验要求对照

| 实验要求 | 实现 | 代码位置 |
|---|---|---|
| a) 搭建 SSL 环境 | Python `ssl` + `cryptography` | `tools/make_ca.py` |
| b) 生成并使用自验证证书 | 自建根 CA + 服务器证书 | `secauth/ca.py`, `secauth/tls.py` |
| c) 配置 CA 并在线验证 | CA 签发用户证书 + 在线验证（验签/有效期/CRL） | `secauth/ca.py`, `tools/verify_cert.py` |
| d) C/S 聊天、客户端服务器分离 | Socket+TLS 服务器 + Tkinter 客户端 | `chat/chat_server.py`, `chat/chat_client_gui.py` |
| e) 会话密钥协商与加密通信（多用户） | TLS1.3 ECDHE + 广播/私聊 | `chat/` |
| f) 注册/登录网页 + 单向/双向认证 | HTTPS 门户 + 客户端证书 | `web/web_server.py` |

## 快速开始

```bash
pip install cryptography

# 一键自测（初始化 CA + 运行全部自动化测试）
python run_demo.py

# 启动 HTTPS 门户：浏览器访问 https://127.0.0.1:8443 注册、下载 .p12
python web/web_server.py

# 启动聊天服务器 + 两个图形客户端（用 .p12 登录，即可互聊）
python chat/chat_server.py
python chat/chat_client_gui.py
```

也可双击 `启动_服务与门户.bat` / `一键演示聊天.bat`。

## 目录结构

```
secauth/   核心库：ca / crypto_util / store / tls / protocol / config
web/       HTTPS 门户（注册/登录/PKI/验证）
chat/      TLS 聊天服务器 + Tkinter/命令行客户端
tools/     CLI：make_ca / issue_cert / verify_cert
tests/     自动化测试（CA / 存储 / 端到端 TLS / Web）
run_demo.py / start_all.py
```

## 安全设计要点

1. 信任链：根 CA（自签名 4096 位）→ 服务器/用户证书（2048 位）。
2. 单向认证：客户端用 CA 校验服务器证书。
3. 双向认证：聊天服务器要求客户端证书并按 CN 绑定身份。
4. 会话密钥：TLS 握手 ECDHE 前向安全协商，AES-GCM 加密通信。
5. 口令：PBKDF2-HMAC-SHA256 + 盐 + 20 万次迭代。

## 测试

```bash
python tests/test_ca.py
python tests/test_store.py
python tests/test_end_to_end.py
python tests/test_web.py
```
