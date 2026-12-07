"""
secauth —— 安全认证系统核心库
Secure Authentication System core package.

模块划分：
    config       全局路径与端口配置
    crypto_util  底层密码学工具（密钥、指纹、口令散列、PKCS#12）
    ca           自建 CA（根证书、签发服务器/用户证书、在线验证、CRL）
    store        用户与证书存储（注册、口令校验、证书绑定）
    tls          SSLContext 构造（单向认证 / 双向认证）
    protocol     聊天消息帧（长度前缀 + JSON）
"""

__version__ = "1.0.0"
__author__ = "杨笑语 (U202342559)"
