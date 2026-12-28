<p align="center">
  <img src="./docs/assets/elyvienne-logo.svg" alt="Elyvienne Logo" width="540" />
</p>

<p align="center">
  🌐 <a href="./README.md">English</a> · <a href="./README.id.md">Bahasa Indonesia</a> · <strong>简体中文</strong>
</p>

# Elyvienne

> **未经授权，绝不暴露。** (*Nothing Revealed Without Authorization.*)

[![Release: v2.0.0](https://img.shields.io/badge/Release-v2.0.0-brightgreen.svg)](https://github.com/AlulCode45/Elyvienne/releases/tag/v2.0.0)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Edition%202024-orange.svg)](https://www.rust-lang.org/)
[![TLS](https://img.shields.io/badge/Transport-TLS%201.3%20mTLS-green.svg)](#3-运行时授权与解密流程)
[![Crypto](https://img.shields.io/badge/AEAD-AES--256--GCM%20%7C%20ChaCha20--Poly1305-purple.svg)](#6-加密文件格式-elvn-v1-enc)

**Elyvienne** 是一套使用 **Rust** 构建的集中式加密授权与**运行时内存解密**基础设施。它在客户端服务器上以静态加密形式（`.enc`）保护源码与资源文件，同时将密钥管理、访问控制、密钥轮换和实时吊销集中交由中心授权服务（**Elyvienne Core**）统一管控。

- **产品需求文档:** [PRD.md](./PRD.md) · [PRD_V2.md](./PRD_V2.md)
- **技术架构规范:** [TECH_SPEC.md](./TECH_SPEC.md) · [TECH_SPEC_V2.md](./TECH_SPEC_V2.md)
- **架构深度解析:** [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)
- **HTTP API 参考:** [docs/API_REFERENCE.md](./docs/API_REFERENCE.md)
- **CLI 使用指南:** [docs/CLI_GUIDE.md](./docs/CLI_GUIDE.md)
- **生产部署指南:** [deploy/DEPLOYMENT.md](./deploy/DEPLOYMENT.md)
- **安全策略:** [SECURITY.md](./SECURITY.md)
- **更新日志与贡献指南:** [CHANGELOG.md](./CHANGELOG.md), [CONTRIBUTING.md](./CONTRIBUTING.md)

---

## 1. 核心特性

- **静态加密存储（`.enc`）：** 部署前使用 `ELVN` v1 分块 AEAD 格式（`AES-256-GCM` 或 `ChaCha20-Poly1305`）对源码（`HTML`、`CSS`、`JS`、图片、二进制文件以及 Python/Node/PHP/Go 模块）进行加密。
- **磁盘零明文：** **Elyvienne Agent**、各语言 SDK 以及 FUSE VFS 仅在内存中（`Zeroizing` 缓冲区）解密数据块，绝不向磁盘写入任何明文文件。
- **集中式信封密钥管理：** 基于 `AES-256-KW`（RFC 3394）的三层密钥体系（**Master Key → Client KEK → Resource DEK**），主密钥永不离开 Core。
- **TLS 1.3 双向认证 + 临时密钥协商：** Agent 与 Core 之间采用 TLS 1.3 mTLS 证书指纹绑定、`Ed25519` 请求/响应签名、防重放校验以及 `X25519 + HKDF-SHA-256` 临时传输包装。
- **默认故障关闭（Fail-Closed）：** Core 不可达、超时、客户端被暂停/吊销/过期或 AEAD 标签校验失败时立即拒绝请求，不释放任何明文。
- **零停机密钥轮换与实时吊销：** 常规轮换将旧 KEK 降级为 `DECRYPT_ONLY`；紧急轮换或客户端吊销通过 SSE / Redis Pub/Sub 实时清除边缘缓存。
- **HTTP `Range` 与 `HEAD` 支持：** 固定步长分块支持 $O(1)$ 字节偏移定位，完整响应 `206 Partial Content`。
- **v2.0 多语言与企业生态：** C-ABI 共享引擎（`elyvienne-ffi`）、**Python / Node.js / PHP / Go** 原生 SDK、Linux 只读虚拟文件系统（`elyvienne-fuse`）、多管理员 **RBAC**、**HashiCorp Vault Transit** KMS 集成及 **Redis Pub/Sub** 吊销总线。

---

## 2. 系统架构

```mermaid
flowchart TB
    Visitor["访问者 / 应用客户端"]
    Nginx["Nginx 反向代理 (proxy_buffering off)"]
    Agent["Elyvienne Agent / SDK / FUSE VFS (内存解密)"]
    Storage[("客户端存储 (仅 .enc 加密文件)")]
    Cache["有界 LRU 授权缓存 (Zeroizing DEK, 短 TTL)"]
    Core["Elyvienne Core (集中授权中心 + RBAC)"]
    DB[("SQLite / PostgreSQL (客户端, 封装 KEK, 审计日志, 管理员)")]
    MasterKey["主密钥 / Vault Transit KMS (仅 Core 可访问)"]

    Visitor -- "HTTPS" --> Nginx
    Nginx -- "HTTP/1.1 (无磁盘临时文件)" --> Agent
    Agent -- "读取 .enc 头与分块" --> Storage
    Agent <-- "查询 / 缓存短生命期 DEK" --> Cache
    Agent <-- "TLS 1.3 mTLS + Ed25519 + X25519" --> Core
    Core <--> DB
    Core --- MasterKey
```

---

## 3. 运行时授权与解密流程

```mermaid
sequenceDiagram
    autonumber
    actor V as 访问者
    participant N as Nginx
    participant A as Elyvienne Agent
    participant S as 存储 (.enc)
    participant C as Elyvienne Core

    V->>N: GET /index.html
    N->>A: 转发 HTTP GET
    A->>S: 校验路径并解析 ELVN v1 文件头
    Note over A: 检查有界 LRU 缓存 (未命中时触发 SingleFlight)
    alt 缓存未命中
        A->>A: 生成临时 X25519 密钥对 + request_id
        A->>C: POST /api/v1/decrypt/authorize (mTLS + Ed25519 签名)
        C->>C: 校验 mTLS 指纹、重放窗口、Ed25519 签名、客户端与密钥状态
        C->>C: 解封 KEK (MasterKey) -> 解封 DEK (KEK)
        C->>C: 使用 X25519 + HKDF-SHA-256 + AES-256-KW 重包装 DEK
        C-->>A: 200 OK (签名响应 + transport_wrapped_dek)
        A->>A: 验证 Core Ed25519 签名并将 DEK 解封至 Zeroizing 内存
    end
    A->>S: 读取加密分块 0..N
    A->>A: 校验 AEAD 标签并在内存中解密分块
    A-->>N: 流式输出明文 (Cache-Control: no-store)
    N-->>V: HTTPS 200 OK
```

---

## 4. 密钥层级与密码学原语

```mermaid
flowchart TD
    MK["Elyvienne Master Key (256位, 仅 Core / Vault)"]
    KEK["Client KEK (256位, 按客户端分版本)"]
    DEK["Resource DEK (256位, 单文件随机生成)"]
    ENC["加密资源分块 (.enc 数据体)"]

    MK -- "AES-256-KW (RFC 3394)" --> KEK
    KEK -- "AES-256-KW (存储于 .enc 文件头)" --> DEK
    DEK -- "AES-256-GCM / ChaCha20-Poly1305" --> ENC
```

| 用途 | 标准 / 算法 | Crate |
|---|---|---|
| 分块 AEAD 加密 | `AES-256-GCM`（首选）、`ChaCha20-Poly1305`（备选） | `aes-gcm`, `chacha20poly1305` |
| 信封与传输密钥封装 | `AES-256-KW` (RFC 3394) | `aes-kw` |
| 传输密钥协商 | 临时 `X25519` + `HKDF-SHA-256` | `x25519-dalek`, `hkdf`, `sha2` |
| 请求 / 响应签名 | `Ed25519` | `ed25519-dalek` |
| 传输层安全 | `TLS 1.3` 双向认证 (mTLS) | `rustls`, `tokio-rustls`, `reqwest` |
| 内存安全 | 释放时自动清零 | `zeroize` |

---

## 5. 客户端与密钥生命周期

```mermaid
stateDiagram-v2
    [*] --> ACTIVE: POST /api/v1/clients (KEK v1 ACTIVE)
    ACTIVE --> SUSPENDED: PATCH status (SUSPENDED)
    SUSPENDED --> ACTIVE: PATCH status (ACTIVE)
    ACTIVE --> EXPIRED: 到期 / PATCH
    EXPIRED --> ACTIVE: 续期恢复
    ACTIVE --> REVOKED: POST /revoke (永久吊销)
    SUSPENDED --> REVOKED: POST /revoke (永久吊销)
    EXPIRED --> REVOKED: POST /revoke (永久吊销)
    REVOKED --> [*]: 全部密钥 REVOKED (不可恢复)
```

---

## 6. 加密文件格式（`ELVN` v1 `.enc`）

每个 `.enc` 文件由大端序二进制文件头和 $N = \max(1, \lceil \text{plaintext\_size} / \text{chunk\_size} \rceil)$ 个带认证分块组成：

| 偏移 | 字段 | 大小 | 说明 |
|---|---|---|---|
| `0` | `magic` | 4 B | `b"ELVN"` (`0x454C564E`) |
| `4` | `format_version` | 1 B | `0x01` |
| `5` | `algorithm_id` | 1 B | `0x01` (AES-256-GCM) 或 `0x02` (ChaCha20-Poly1305) |
| `6` | `flags` | 2 B | 保留字段 (`0x0000`) |
| `8` | `key_version` | 4 B | 客户端 KEK 版本 (`>= 1`) |
| `12` | `chunk_size` | 4 B | 默认 `65536` (`4096..=4194304`) |
| `16` | `plaintext_size` | 8 B | 原始明文文件精确字节数 |
| `24` | `base_nonce` | 12 B | CSPRNG 96位基础 Nonce |
| `36..` | `client_id`, `resource_id`, `content_type` | `u16` + UTF-8 | 长度前缀元数据 |
| `..` | `wrapped_dek` | `u16` + 40 B | 经客户端 KEK 封装的 DEK (`AES-256-KW`) |

---

## 7. 工作区与 SDK 结构

| 组件 | 职责 |
|---|---|
| [`crates/elyvienne-common`](./crates/elyvienne-common) | 共享领域枚举（`ClientStatus`, `KeyStatus`, `Algorithm`, `AdminRole`）与 API DTO |
| [`crates/elyvienne-crypto`](./crates/elyvienne-crypto) | `ELVN` v1 编解码、信封封装、分块 AEAD 引擎与范围解密器 |
| [`crates/elyvienne-cli`](./crates/elyvienne-cli) | 命令行工具（`keygen`, `encrypt`, `reencrypt`, `inspect`, `verify`, `--zip`） |
| [`crates/elyvienne-core`](./crates/elyvienne-core) | 集中授权服务端（`axum`, SQLite/PostgreSQL, mTLS, RBAC, Vault Transit, Redis Bus） |
| [`crates/elyvienne-agent`](./crates/elyvienne-agent) | 边缘反向代理网关（`axum`, mTLS, LRU 缓存, SSE 吊销, `Range` 支持） |
| [`crates/elyvienne-ffi`](./crates/elyvienne-ffi) | C-ABI 共享库（`libelyvienne_ffi`）+ `include/elyvienne.h` |
| [`crates/elyvienne-fuse`](./crates/elyvienne-fuse) | 只读虚拟文件系统（`--features linux-fuse`） |
| [`sdks/python`](./sdks/python) | Python SDK（`ctypes` FFI、`sys.meta_path` 导入钩子、ASGI/WSGI 中间件） |
| [`sdks/node`](./sdks/node) | 零依赖 Node.js ESM SDK（`module.register` 加载器、Express/Next.js 中间件） |
| [`sdks/php`](./sdks/php) | PHP 8.2+ SDK（`ext-ffi`、`elyvienne://` 流包装器、Laravel 中间件与服务提供者） |
| [`sdks/go`](./sdks/go) | 纯 Go SDK（零 CGO、`ELVN` v1 + `net/http` / Gin 中间件） |

---

## 8. 快速开始

```bash
# 编译并运行全部 Rust 工作区测试
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# 生成密钥并加密目录为 .enc 或 .zip
cargo run -p elyvienne-cli -- keygen --kind master
cargo run -p elyvienne-cli -- keygen --kind kek
cargo run -p elyvienne-cli -- encrypt \
  --input ./dist \
  --output /var/www/elyvienne-enc \
  --client-id client_123 \
  --kek-hex "<CLIENT_KEK_HEX>"
```

---

## 9. 开源协议

本项目采用 **MIT 开源协议** — 详情请见 [LICENSE](./LICENSE)。
