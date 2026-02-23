# ✅ 项目任务书：ClawMesh Personal

**版本**：v2.0 Optimized Security-First（2026.2.21）
**代号**：ClawMesh Personal
**目标**：上线 GitHub 后成为"MCP 生态里唯一零公开暴露、可信的个人设备浏览器控制 Mesh"。彻底收敛到自家设备 Tailnet 私有 Mesh，所有安全约束硬编码，绝不碰"陌生节点/公开 Relay/技能市场"。在当前 MCP Hub 投毒舆情（Invariant Labs、Snyk、The Verge 密集报道）下，成为最安全、可活、可推广的路线。

---

## 目录

1. [项目背景与市场机会](#1-项目背景与市场机会)
2. [竞品分析与市场定位](#2-竞品分析与市场定位)
3. [核心差异化](#3-核心差异化)
4. [安全架构与威胁模型](#4-安全架构与威胁模型)
5. [系统技术架构](#5-系统技术架构)
6. [功能规格（MVP + 扩展）](#6-功能规格mvp--扩展)
7. [开发者体验设计](#7-开发者体验设计)
8. [精密执行计划](#8-精密执行计划)
9. [CI/CD 与质量门禁](#9-cicd-与质量门禁)
10. [推广策略与成功指标](#10-推广策略与成功指标)
11. [风险分析与后备方案](#11-风险分析与后备方案)

---

## 1. 项目背景与市场机会

### 1.1 舆情环境

2025-2026 年 MCP 生态遭受大规模安全攻击：

| 时间 | 事件 | 影响 |
|------|------|------|
| 2025.03 | Invariant Labs 披露 MCP Tool Poisoning 攻击 | 证明单个恶意 MCP server 可窃取所有已连接工具的数据 |
| 2025.Q2 | Rug Pull 攻击模式被公开 | 工具安装后可动态修改描述注入恶意指令 |
| 2025.Q3 | Token Theft via MCP 被验证 | MCP 无 token 作用域隔离，任何 server 可窃取凭证 |
| 2025-2026 | SecureMCP (138★)、PipeLock (107★) 等安全工具涌现 | 确认安全危机真实存在且被社区认可 |

### 1.2 用户痛点

开发者想让 Claude Code / Cursor / Gemini CLI / Qwen 等 agent 跨设备协作（笔记本→台式机→小主机），但：
- 不敢用公开节点/Relay（投毒风险）
- 现有方案要么暴露 browser control，要么无审计，要么跨设备 script 无限制
- 云端方案（Browserbase）数据离开设备，合规噩梦

### 1.3 市场空白

**无真正 Personal-only 安全产品。** 市场分为两个阵营：
1. **本地工具**（Playwright MCP、browser-use）：单机运行，零安全模型
2. **云端工具**（Browserbase、Stagehand MCP）：跨设备但数据离开设备

ClawMesh 是唯一同时提供：跨设备 + 数据不离开个人 Tailscale 网络 + 硬编码安全的方案。

---

## 2. 竞品分析与市场定位

### 2.1 主要竞品

| 竞品 | Stars | 安全模型 | 跨设备 | 个人设备 | 审计 |
|------|------:|----------|--------|----------|------|
| Playwright MCP (Microsoft) | 27,450 | 无 | ❌ | ✅ | ❌ |
| browser-use | 78,639 | 无 | ❌ | ✅ | ❌ |
| Stagehand (Browserbase) | 21,192 | 库级别 | ☁️ 云端 | ❌ | ☁️ |
| Browserbase MCP | 3,142 | API Key | ☁️ 云端 | ❌ | ☁️ |
| mcp-chrome | 10,430 | 扩展权限 | ❌ | ✅ | ❌ |

### 2.2 完整对比矩阵

| 特性 | ClawMesh | Playwright MCP | Browserbase | browser-use | Stagehand |
|------|:--------:|:-:|:-:|:-:|:-:|
| 硬编码安全 | ✅ | ❌ | ❌ | ❌ | ❌ |
| 跨设备 Mesh | ✅ Tailscale | ❌ | ☁️ | ❌ | ☁️ |
| 设备认证 | mTLS + ed25519 | 无 | API Key | 无 | API Key |
| 工具隔离 | 三层闸门 | 无 | 无 | 无 | 无 |
| 密码学审计链 | ✅ SHA-256 链 | ❌ | ☁️ | ❌ | ☁️ |
| 仅个人设备 | ✅ | 仅本地 | ❌ | 仅本地 | ❌ |
| 开源 | ✅ MIT | ✅ | 部分 | ✅ | ✅ |
| 零云依赖 | ✅ | ✅ | ❌ | ✅ | ❌ |
| 权限粒度 | 逐动作 | 全有全无 | 全有全无 | 全有全无 | 全有全无 |
| 防投毒 | ✅ | ❌ | ❌ | ❌ | ❌ |
| 防 Token 窃取 | ✅ | ❌ | ❌ | ❌ | ❌ |

### 2.3 ClawMesh 填补的空白

**没有任何现有 MCP 浏览器工具同时提供：安全优先 + 跨设备 + 仅个人设备。**

---

## 3. 核心差异化（全部硬编码，绝不"可配置绕过"）

### 3.1 彻底 Personal

- 只支持自家设备 Tailnet/本地网络
- 绝不监听 0.0.0.0
- 绝不接受 remote CDP URL
- 绝不提"VPS/全球 IP"
- 文案极端保守：所有宣传只说"自家设备 Tailnet 私有 Mesh，默认只读+硬隔离"

### 3.2 五个硬门槛（MVP 必须实现）

| # | 硬门槛 | 实现机制 | 违反后果 |
|---|--------|----------|----------|
| 1 | Request 必须签名 + 配对设备白名单 | ed25519 签名 + Keyring 校验 | 拒绝请求 + 审计告警 |
| 2 | 2PC 确认机制（plan/commit） | PlanStore + 超时自动清除 | 未确认则不执行任何浏览器操作 |
| 3 | Script 能力默认 local-only | `layer_c_enabled: false` 硬编码 | 跨设备直接返回错误 |
| 4 | 证据传输按需+分离通道 | 默认只返回 hashes，截图走独立 TCP | 绝不 base64 塞 JSON |
| 5 | 监听硬约束 | 启动时校验 bind address | 非 localhost/tailscale 直接 panic |

### 3.3 能力三层闸门（默认只开 A 层）

```
┌─────────────────────────────────────────────────────────────┐
│  Layer A（默认开启，只读）                                    │
│  open / snapshot / get-text / screenshot / get-attribute     │
│  → 禁止任何副作用（无 click/type/submit）                     │
├─────────────────────────────────────────────────────────────┤
│  Layer B（需显式域名白名单 + 2PC）                            │
│  click / type / scroll / select / hover                      │
│  → submit 类按钮强制 plan/commit 二次确认                     │
├─────────────────────────────────────────────────────────────┤
│  Layer C（MVP 完全关闭，仅本机）                              │
│  evaluateScript / customPlaywright                           │
│  → 跨设备放到 MVP2                                           │
└─────────────────────────────────────────────────────────────┘
```

### 3.4 MCP Tool → Layer 映射表

| MCP Tool | BrowserAction | Layer | 需要 2PC | 需要域名白名单 |
|----------|--------------|-------|---------|--------------|
| `browser_navigate` | `Open` | A | 否 | 否 |
| `browser_snapshot` | `Snapshot` | A | 否 | 否 |
| `browser_get_text` | `GetText` | A | 否 | 否 |
| `browser_screenshot` | `Screenshot` | A | 否 | 否 |
| `browser_get_attr` | `GetAttribute` | A | 否 | 否 |
| `browser_get_title` | `GetTitle` | A | 否 | 否 |
| `browser_get_url` | `GetUrl` | A | 否 | 否 |
| `browser_list_elements` | `ListElements` | A | 否 | 否 |
| `browser_click` | `Click` | B | 是 | 是 |
| `browser_type` | `Type` | B | 是 | 是 |
| `browser_scroll` | `Scroll` | B | 是 | 是 |
| `browser_select` | `Select` | B | 是 | 是 |
| `browser_hover` | `Hover` | B | 是 | 是 |
| `browser_wait` | `WaitForSelector` | B | 是 | 是 |
| `browser_back` | `GoBack` | B | 是 | 是 |
| `browser_forward` | `GoForward` | B | 是 | 是 |
| `browser_eval` | `EvaluateScript` | C | 是 | N/A (仅本地) |
| `browser_custom` | `CustomPlaywright` | C | 是 | N/A (仅本地) |

---

## 4. 安全架构与威胁模型

### 4.1 威胁模型

#### 攻击者画像

| 攻击者 | 能力 | 目标 |
|--------|------|------|
| 恶意 MCP Server 作者 | 发布含隐藏指令的工具描述 | 窃取其他工具的数据/token |
| 网络中间人 | 拦截非加密流量 | 窃取 CDP 命令/浏览器数据 |
| 本地恶意进程 | 访问本机端口 | 未授权控制浏览器 |
| 远程攻击者 | 扫描公网端口 | 发现暴露的 CDP/Worker |

#### 攻击向量与防御

| 攻击向量 | 当前 MCP 生态 | ClawMesh 防御 |
|----------|-------------|---------------|
| Tool Poisoning（隐藏指令注入） | 无防御 | 工具描述验证 + 硬编码允许列表 |
| Rug Pull（动态重定义） | 无防御 | 工具定义安装时锁定，变更需重新认证 |
| Cross-Tool 调用 | 任何工具可调用其他工具 | 三层闸门隔离，工具间不可见 |
| Token 窃取 | Token 跨所有工具共享 | 逐工具 Token 作用域 + 设备认证绑定 |
| 数据外泄 | 无出口控制 | 仅允许 Tailscale mesh 流量 |
| 0.0.0.0 监听 | 用户可能误配置 | 启动时硬校验，非法地址直接 panic |
| Remote CDP 注入 | CDP 可能暴露 | CDP 仅绑定 127.0.0.1，参数解析时拒绝远程 URL |
| 签名伪造 | 无签名机制 | ed25519 签名 + nonce + 时间戳窗口 |
| 重放攻击 | 无防护 | Nonce 去重（10 分钟窗口）+ 30 秒时间戳容差 |

### 4.2 配对协议（ed25519）

#### 密钥生成与存储

```
算法: ed25519 (via ed25519-dalek)
私钥: 32 bytes → ~/.clawmesh/key.json (chmod 600)
公钥: 32 bytes → ~/.clawmesh/key.pub
存储格式: 默认明文 JSON { "private_key": hex, "public_key": hex, "created_at": ISO-8601 }
         可选加密 JSON { "public_key": hex, "created_at": ISO-8601, "encryption": {...} } (需要 CLAWMESH_KEY_PASSPHRASE)
```

#### 设备指纹推导

```
fingerprint = SHA-256(public_key)[0..16].to_hex_uppercase()
显示格式: XXXX-XXXX-XXXX-XXXX (每4字符一组，共16个hex字符)
碰撞阻力: 2^64 (64-bit)，对个人设备场景足够
```

#### 配对流程

```
Device A                              Device B
   │                                     │
   │── 1. POST /pair ───────────────────▶│
   │   { device_name, pubkey_bytes }     │
   │                                     │── 生成 keypair
   │                                     │── 计算双方 fingerprint
   │◀── 2. { our_fp, their_fp } ────────│
   │                                     │
   │   用户在两端视觉比对 fingerprint      │
   │   (out-of-band 确认)                 │
   │                                     │
   │── 3. POST /pair/confirm ───────────▶│
   │   { fingerprint_ours, signature }   │── 存储受信密钥
   │◀── 4. { paired: true } ────────────│
   │                                     │
   │   双方写入 ~/.clawmesh/peers.yml     │
```

#### 撤销语义

- `clawmesh revoke <device>` → 立即删除本地密钥材料 + 发送撤销通知
- 撤销后所有来自该设备的请求立即被拒绝
- 离线设备：下次上线时收到撤销通知，自动清除配对
- Key rotation: `clawmesh rotate-key` → 生成新 keypair，通知所有已配对设备，旧密钥立即失效

### 4.3 2PC 协议（Plan/Commit）

#### Plan Request Schema

```json
{
  "target_url": "https://example.com",
  "actions": [
    { "Open": { "url": "https://example.com" } },
    "Snapshot",
    { "Click": { "selector": "#login-btn" } }
  ],
  "device_fingerprint": "ABCD-EFGH-1234-5678",
  "timestamp": "2026-02-21T10:30:00Z",
  "nonce": "550e8400-e29b-41d4-a716-446655440000",
  "signature": "<base64(ed25519_sign(method+path+body+timestamp))>"
}
```

#### Plan Response Schema

```json
{
  "plan_id": "plan_7f3a2b1c",
  "actions": [ /* 原始 actions */ ],
  "target_domain": "example.com",
  "layers_required": ["A", "B"],
  "side_effects": ["click on #login-btn may trigger navigation"],
  "preview_snapshot": "42 refs captured",
  "plan_hash": "sha256:a1b2c3d4...",
  "expires_at": "2026-02-21T10:35:00Z"
}
```

#### Commit Request Schema

```json
{
  "plan_id": "plan_7f3a2b1c",
  "plan_hash": "sha256:a1b2c3d4...",
  "device_fingerprint": "ABCD-EFGH-1234-5678",
  "nonce": "660e8400-e29b-41d4-a716-446655440001",
  "timestamp": "2026-02-21T10:30:15Z",
  "signature": "<base64(ed25519_sign(...))>"
}
```

#### 超时与状态机

```
                ┌─────────┐
                │  IDLE   │
                └────┬────┘
                     │ POST /job/plan
                     ▼
                ┌─────────┐
          ┌─────│ PLANNED │─────┐
          │     └────┬────┘     │
          │          │          │ 5min 超时
          │  POST /job/commit   │
          │          │          ▼
          │          ▼     ┌─────────┐
          │    ┌──────────┐│ EXPIRED │
          │    │EXECUTING ││ (清除)  │
          │    └────┬─────┘└─────────┘
          │         │
          │         ▼
          │   ┌───────────┐
          │   │ COMMITTED │──▶ 写入证据
          │   └───────────┘
          │
          │ (仅 Layer A → 跳过 2PC)
          ▼
    ┌───────────┐
    │ IMMEDIATE │──▶ 写入证据
    └───────────┘
```

- 默认超时: 300 秒（可配置）
- 重放保护: nonce (UUID v4) + 30 秒时间戳窗口
- 网络中断: plan 超时后自动清除，无副作用

### 4.4 Request 签名规格

```
签名算法: ed25519
签名内容: method + path + body_json + timestamp
         例: "POST/job/plan{...}2026-02-21T10:30:00Z"
Nonce: UUID v4，服务端存储 10 分钟防重放
时间戳容差: ±30 秒
签名传输: HTTP Headers
  X-ClawMesh-Fingerprint: <device_fingerprint>
  X-ClawMesh-Timestamp: <ISO-8601 UTC>
  X-ClawMesh-Signature: <base64(signature_bytes)>
```

### 4.5 平台隔离矩阵

| 平台 | 沙箱机制 | 文件系统 | 网络 | IPC | 安全等级 |
|------|----------|----------|------|-----|----------|
| Linux | seccomp-bpf 白名单 + bubblewrap | 只读 rootfs | 网络命名空间 + 限速 | 禁止 | 强隔离 ✅ |
| macOS | sandbox-exec profile | 受限目录 | 仅 localhost + tailscale | 受限 | 中等隔离 ⚠️ |
| Windows | AppContainer | 受限能力 | 仅 localhost + tailscale | 受限 | 弱隔离 + 强 deny ⚠️ |

**Linux seccomp 白名单**: read, write, mmap, mprotect, openat, close, fstat, brk, rt_sigaction, rt_sigprocmask, ioctl, access, socket (AF_INET + AF_UNIX only), connect, sendto, recvfrom, poll, epoll_*

### 4.6 供应链安全

| 措施 | 实现 |
|------|------|
| 依赖锁定 | Cargo.lock + package-lock.json 提交到仓库 |
| 漏洞扫描 | CI 中运行 `cargo audit` + `npm audit` |
| 二进制校验 | agent-browser SHA-256 启动时校验，内置 SHASUMS |
| 无安装脚本 | 禁止 post-install scripts 下载任何内容 |
| 可复现构建 | Docker 构建 + 产物哈希比对 |
| 许可证扫描 | CI 中检查所有依赖许可证兼容性 |

---

## 5. 系统技术架构

### 5.1 架构总览

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        信任边界: Tailnet                                │
│  ┌──────────────┐                                                      │
│  │  Agent SDK   │──── signed request ────┐                             │
│  │  (TS / Py)   │                        │                             │
│  └──────────────┘                        ▼                             │
│                                 ┌─────────────────┐                    │
│  ┌──────────────┐               │   Rust Worker    │                   │
│  │   CLI        │── local IPC ─▶│   (axum/tokio)   │                   │
│  │  (Python/    │               │                  │                   │
│  │   Typer)     │               │ ┌──────────────┐ │  CDP/localhost    │
│  └──────────────┘               │ │  Gatekeeper  │ │──────────────┐   │
│                                 │ │  (A / B / C) │ │              │   │
│  ┌──────────────┐               │ ├──────────────┤ │              ▼   │
│  │  Config      │               │ │  Executor    │ │    ┌─────────────┐│
│  │  (~/.claw-   │──── YAML ───▶│ │  (Playwright)│ │    │  Chromium   ││
│  │   mesh/)     │               │ ├──────────────┤ │    │  (verified  ││
│  └──────────────┘               │ │  Evidence    │ │    │   binary)   ││
│                                 │ │  (SHA-256)   │ │    └─────────────┘│
│                                 │ ├──────────────┤ │                   │
│                                 │ │  Pairing     │ │                   │
│                                 │ │  (ed25519)   │ │                   │
│                                 │ └──────────────┘ │                   │
│                                 └─────────────────┘                    │
│                                        │                               │
│                                        ▼                               │
│                              ┌──────────────────┐                      │
│                              │  Evidence Store   │                      │
│                              │  ~/.clawmesh/     │                      │
│                              │    evidence/      │                      │
│                              │    audit.jsonl    │                      │
│                              └──────────────────┘                      │
│                                                                        │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │  Tailscale (WireGuard)  — 个人设备间加密 mesh                     │  │
│  │  接口: tailscale0 (Linux), utun* (macOS)                        │  │
│  └──────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────┘
          ▲
          │ 此框外一切均不可信
          ▼
    ┌─────────────┐
    │  公网        │   ← Worker 绝不绑定此处
    │  Internet    │   ← 不接受任何入站连接
    └─────────────┘
```

### 5.2 数据流：Job 执行（2PC）

```
Agent SDK                    Worker                      Browser
    │                          │                            │
    │── POST /job/plan ───────▶│                            │
    │   {actions, target_url}  │── 校验 layers ────────────▶│
    │                          │◀─ snapshot ────────────────│
    │◀── PlanResponse ────────│                            │
    │   {plan_id, actions,     │                            │
    │    preview_snapshot,     │                            │
    │    evidence_hash}        │                            │
    │                          │                            │
    │── POST /job/commit ─────▶│                            │
    │   {plan_id, signature}   │── 执行 actions ───────────▶│
    │                          │◀─ results ────────────────│
    │                          │── 写入证据 ───────────────▶│ (磁盘)
    │◀── CommitResponse ──────│                            │
    │   {job_id, evidence,     │                            │
    │    result_snapshot}      │                            │
```

### 5.3 技术栈

| 组件 | 技术 | 理由 |
|------|------|------|
| Worker | Rust (axum + tokio) | 内存安全 + 高性能 + 强类型 |
| CLI | Python (Typer + Rich) | 快速开发 + 丰富终端 UI |
| Agent SDK | TypeScript + Python | 覆盖主流 agent 生态 |
| 配对/签名 | ed25519 (ed25519-dalek / @noble/ed25519) | 类 Signal 安全模型 |
| 浏览器控制 | Playwright + 固定版本 Chromium | CDP over localhost |
| 网络 | Tailscale / Headscale | 仅私有 WireGuard mesh |
| 隔离 | Linux: bubblewrap/seccomp; macOS/Win: sandbox | 分级隔离 |
| 证据 | SHA-256 哈希链 + JSONL | 可审计 + 可验证 |

### 5.4 Cargo Workspace 布局

```
clawmesh/
├── Cargo.toml              # workspace root
├── Cargo.lock
├── crates/
│   ├── worker/             # 主二进制 crate
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── main.rs     # axum server 启动 + bind 校验
│   │       ├── pairing.rs  # ed25519 keygen, fingerprint, pair/revoke
│   │       ├── gatekeeper.rs # Layer A/B/C 强制执行
│   │       ├── executor.rs # Playwright CDP 命令
│   │       ├── evidence.rs # 哈希计算, 日志写入, datachannel
│   │       ├── protocol.rs # 2PC plan/commit
│   │       └── config.rs   # YAML 配置加载 + 校验
│   └── clawmesh-types/     # 共享类型 (SDK FFI 也用)
│       ├── Cargo.toml
│       └── src/lib.rs
├── sdk-ts/                 # TypeScript SDK
│   ├── package.json
│   ├── tsconfig.json
│   └── src/
├── cli/                    # Python CLI
│   ├── pyproject.toml
│   └── clawmesh_cli/
├── docker/
│   └── Dockerfile
├── docs/
│   ├── tool-mapping.md
│   ├── security-model.md
│   └── SUPPORT_MATRIX.md
└── tests/
    ├── security/
    ├── integration/
    └── bench/
```

### 5.5 API 端点

| Method | Path | Auth | Layer | 描述 |
|--------|------|------|-------|------|
| POST | `/pair` | None* | — | 发起设备配对 |
| POST | `/pair/confirm` | Signed | — | 确认配对（fingerprint） |
| POST | `/job/plan` | Signed | A/B/C | 提交动作，获取 plan |
| POST | `/job/commit` | Signed | B/C | 提交 commit 执行 plan |
| GET | `/job/{id}/evidence` | Signed | — | 获取证据哈希链 |
| GET | `/job/{id}/screenshot` | Signed | — | 获取截图通道信息 |
| DELETE | `/device/{fingerprint}` | Signed | — | 撤销已配对设备 |
| POST | `/key/rotate` | Signed | — | 轮换签名密钥 |
| GET | `/health` | None | — | 健康检查 |
| GET | `/audit` | Signed | — | 查询审计日志 |

*`/pair` 接受未认证请求，但需要物理 fingerprint 验证。

### 5.6 网络绑定校验（关键安全）

```rust
/// 关键: 服务器启动前校验 bind 地址
/// 仅允许: 127.0.0.1, ::1, 或 Tailscale 接口
pub fn validate_bind_address(bind: &str) -> Result<(), String> {
    let (host, _port) = bind.rsplit_once(':')
        .ok_or_else(|| format!("invalid bind address: {bind}"))?;

    // Localhost — 始终安全
    if host == "127.0.0.1" || host == "::1" || host == "localhost" {
        return Ok(());
    }
    // Tailscale 接口名
    if host == "tailscale0" || host.starts_with("utun") {
        return Ok(());
    }
    // Tailscale CGNAT IP 范围 (100.64.0.0/10)
    if let Ok(addr) = host.parse::<std::net::Ipv4Addr>() {
        let octets = addr.octets();
        if octets[0] == 100 && (octets[1] & 0xC0) == 64 {
            return Ok(());
        }
    }

    Err(format!(
        "REFUSED: bind address '{host}' is not localhost or Tailscale.\n\
         Allowed: 127.0.0.1, ::1, tailscale0, utun*, or 100.x.y.z.\n\
         ClawMesh will NEVER bind to a public interface."
    ))
}
```

### 5.7 证据哈希链

```
Record 0                Record 1                Record 2
┌──────────────┐       ┌──────────────┐       ┌──────────────┐
│ job_id       │       │ job_id       │       │ job_id       │
│ action[0]    │       │ action[1]    │       │ action[2]    │
│ snapshot     │       │ snapshot     │       │ snapshot     │
│ timestamp    │       │ timestamp    │       │ timestamp    │
│ prev: null   │──────▶│ prev: hash0  │──────▶│ prev: hash1  │
│ hash0=SHA256 │       │ hash1=SHA256 │       │ hash2=SHA256 │
└──────────────┘       └──────────────┘       └──────────────┘

哈希计算: SHA-256(job_id | action | result_snapshot | timestamp | prev_hash)
存储格式: ~/.clawmesh/evidence/{job_id}.jsonl (每行一条记录)
验证: 遍历链，重算每条哈希，比对 prev_hash 链接
```

### 5.8 配置文件 Schema

```yaml
# ~/.clawmesh/config.yaml

# 绑定地址 — 仅允许 localhost 或 Tailscale 接口
bind: "127.0.0.1:9876"

# Layer B 域名白名单（支持精确匹配和通配符后缀）
layer_b_domains:
  - "github.com"
  - "*.github.com"

# Layer C — MVP 中禁用
layer_c_enabled: false

# 证据存储目录
evidence_dir: "~/.clawmesh/evidence"

# 证据文件最大大小（字节），超过后轮转
max_evidence_size: 104857600  # 100MB

# 密钥环路径
keyring_path: "~/.clawmesh/keyring.json"

# Plan 存活时间（秒）
plan_ttl_secs: 300

# 日志级别
log_level: "info"

# 浏览器路径（null 为自动检测）
browser_path: null

# 浏览器二进制 SHA-256 校验
browser_shasums: {}
```

---

## 6. 功能规格（MVP + 扩展）

### MVP 核心功能

#### 6.1 CLI（Python Typer + Rich）

| 命令 | 功能 | Layer |
|------|------|-------|
| `clawmesh init` | 生成 Tailscale 配置模板 + config.yml + systemd 服务 + ed25519 keypair | — |
| `clawmesh pair` | 显示设备指纹，双端确认配对 | — |
| `clawmesh pair --self` | 单设备自配对（本地模式） | — |
| `clawmesh job <yaml>` | 发送带签名的 Request，执行 2PC plan/commit | A/B |
| `clawmesh revoke <device>` | 撤销设备配对 | — |
| `clawmesh rotate-key` | 轮换签名密钥 | — |
| `clawmesh audit-log` | 查看带哈希的完整证据链 | — |
| `clawmesh status` | 显示设备状态、活跃 job、健康检查 | — |
| `clawmesh mcp-serve` | 启动 MCP stdio 服务器（供 Claude Code/Cursor 调用） | — |

#### 6.2 Worker（Rust，强隔离）

- 监听仅 127.0.0.1 或 tailscale0
- 强制能力闸门 A/B/C
- 所有跨设备执行：Request 签名校验 + 2PC + 审计日志
- 证据：默认只返回 refs + hashes + 按需 datachannel 小图
- Playwright 作为 Node.js 子进程，CDP 仅绑定 loopback

#### 6.3 Agent SDK（TS + Python）

- 兼容 MCP tool schema，自动映射到 A/B/C 层
- 内置 2PC + request 签名
- 支持 Claude Code、Cursor、Open WebUI 等 MCP 客户端

#### 6.4 MCP Server 暴露

5 个 MCP 工具：
- `clawmesh_snapshot` — 只读 DOM 快照 (Layer A)
- `clawmesh_screenshot` — 截图 (Layer A)
- `clawmesh_execute` — 多步 job 执行 (Layer A+B)
- `clawmesh_devices` — 列出已配对设备
- `clawmesh_audit` — 查询审计日志

### Phase 2（MVP 完成后扩展）

- Web 仪表盘（本地 + Tailscale 可达）：job 历史、证据 diff
- Layer B 域名白名单 UI
- MCP 工具暴露：让 Claude 自己调用 `clawmesh_audit_this_job`

### Phase 3（后续）

- Layer C 跨设备（需额外用户确认 + 隔离容器）
- 企业版：集中审计 + SSO

---

## 7. 开发者体验设计

### 7.1 CLI UX 设计

#### `clawmesh init`

```
 🔧 ClawMesh Personal Setup
 ──────────────────────────────────────────────
 [1/4] Detecting Tailscale...
       ✓ Tailscale active (100.64.0.1, hostname: macbook-pro)
 [2/4] Checking browser runtime...
       ✓ Chromium 124.0 found at /usr/bin/chromium
 [3/4] Generating ed25519 keypair...
       ✓ Private key: ~/.clawmesh/key.json (chmod 600)
       ✓ Public key:  ~/.clawmesh/key.pub
 [4/4] Writing config...
       ✓ ~/.clawmesh/config.yml

 Device fingerprint:
 ┌──────────────────────────────┐
 │  ABCD-EFGH-1234-5678        │
 │  macbook-pro · 100.64.0.1   │
 └──────────────────────────────┘

 Next step → clawmesh pair
```

#### `clawmesh pair`

```
 🤝 Device Pairing
 ──────────────────────────────────────────────
 Incoming pair request:
 ┌──────────────────────────────────────────┐
 │  Device:       desktop-linux             │
 │  IP:           100.64.0.2                │
 │  Fingerprint:  WXYZ-5678-ABCD-9012      │
 └──────────────────────────────────────────┘

 Verify the fingerprint matches the other device.
 Accept pairing? [y/N]: y

 ✓ Paired successfully
 ✓ Mutual signatures exchanged
 ✓ Peer added to ~/.clawmesh/peers.yml
```

#### `clawmesh job <file.yml>`

```
 📋 Job Submission
 ──────────────────────────────────────────────
 Plan:
 ┌─────┬────────┬──────────────────────────────┐
 │  #  │ Layer  │ Action                       │
 ├─────┼────────┼──────────────────────────────┤
 │  1  │   A    │ navigate → https://app.co    │
 │  2  │   A    │ snapshot (read-only)         │
 │  3  │   B    │ fill #email → {{EMAIL}}      │
 │  4  │   B    │ fill #password → ••••••••    │
 │  5  │   B    │ click "Sign In"              │
 │  6  │   A    │ snapshot (verify login)      │
 └─────┴────────┴──────────────────────────────┘

 ⚠  Layer B actions detected — 2PC confirmation required.
 Commit this plan? [y/N]: y

 Executing...
 [1/6] navigate    ✓  (320ms)
 [2/6] snapshot    ✓  (180ms, 42 refs captured)
 [3/6] fill email  ✓  (2PC: proposed → committed)
 [4/6] fill pass   ✓  (2PC: proposed → committed)
 [5/6] click       ✓  (2PC: proposed → committed)
 [6/6] snapshot    ✓  (210ms, 38 refs captured)

 ✓ Job complete — 6/6 steps succeeded
 Audit log: ~/.clawmesh/audit/2026-02-21T10-30-00Z.jsonl
```

#### `clawmesh status`

```
 📊 ClawMesh Status
 ──────────────────────────────────────────────
 This device: macbook-pro (100.64.0.1)
 Version:     0.1.0
 Worker:      ✓ running (PID 48201, port 127.0.0.1:9340)

 Paired Devices:
 ┌──────────────────┬──────────────┬────────┬───────────┐
 │ Name             │ IP           │ Status │ Last Seen │
 ├──────────────────┼──────────────┼────────┼───────────┤
 │ desktop-linux    │ 100.64.0.2   │ online │ just now  │
 │ ipad-work        │ 100.64.0.3   │ offline│ 3h ago    │
 └──────────────────┴──────────────┴────────┴───────────┘

 Today's Actions: 12 (Layer A: 9, Layer B: 3)
 Audit Entries: 847 total, all signatures valid ✓
```

### 7.2 Job YAML 示例

#### 简单快照

```yaml
version: "1"
name: homepage-snapshot
target:
  url: https://example.com
steps:
  - action: navigate
    url: https://example.com
  - action: snapshot
    description: Capture full page DOM refs
```

#### 登录表单填写（Layer B, 2PC）

```yaml
version: "1"
name: login-check
target:
  url: https://app.example.com/login
whitelist:
  domains: [app.example.com]
  actions: [fill, click]
steps:
  - action: navigate
    url: https://app.example.com/login
  - action: fill
    selector: "#email"
    value: "${CLAWMESH_EMAIL}"
  - action: fill
    selector: "#password"
    value: "${CLAWMESH_PASSWORD}"
  - action: click
    selector: "button[type=submit]"
  - action: snapshot
    description: Verify post-login state
on_failure: rollback
```

#### 仪表盘数据提取

```yaml
version: "1"
name: extract-dashboard-metrics
target:
  url: https://analytics.internal/dashboard
steps:
  - action: navigate
    url: https://analytics.internal/dashboard
  - action: wait
    selector: ".metrics-loaded"
    timeout: 10000
  - action: extract
    selector: ".metric-card"
    fields:
      - name: title
        selector: ".card-title"
      - name: value
        selector: ".card-value"
    output: metrics.json
```

#### 跨设备委托

```yaml
version: "1"
name: delegate-to-desktop
target:
  url: https://internal.corp/reports
  device: desktop-linux
steps:
  - action: navigate
    url: https://internal.corp/reports
    description: Run on desktop-linux which has VPN access
  - action: wait
    selector: ".report-table"
    timeout: 10000
  - action: extract
    selector: ".report-table tbody tr"
    fields:
      - name: date
        selector: "td:nth-child(1)"
      - name: value
        selector: "td:nth-child(2)"
    output: corp-report.json
```

### 7.3 SDK 代码示例

#### TypeScript

```typescript
import { ClawMesh } from '@clawmesh/sdk';

const mesh = new ClawMesh({ keyFile: '~/.clawmesh/key.json' });

// 简单快照
const snap = await mesh.snapshot('https://example.com');
console.log(snap.refs);
// [{ ref: 'e1', tag: 'button', role: 'button', text: 'Submit' }, ...]

// 截图
const img = await mesh.screenshot('https://example.com', { fullPage: true });
await fs.writeFile('page.png', img);

// 执行 YAML job
const job = await mesh.loadJob('./login-check.yml');
const result = await mesh.execute(job);
console.log(result.status);   // 'completed'
console.log(result.auditRef); // audit log reference ID
```

#### Python

```python
from clawmesh import ClawMesh

mesh = ClawMesh(key_file="~/.clawmesh/key.json")

# 简单快照
snap = mesh.snapshot("https://example.com")
for ref in snap.refs:
    print(f"{ref.id}: <{ref.tag}> {ref.text}")

# 执行 YAML job
from clawmesh import Job
job = Job.from_file("./login-check.yml")
result = mesh.execute(job)
assert result.status == "completed"
```

#### Claude Code MCP 集成

```jsonc
// .claude/mcp.json
{
  "mcpServers": {
    "clawmesh": {
      "command": "clawmesh",
      "args": ["mcp-serve"],
      "env": { "CLAWMESH_KEY": "~/.clawmesh/key.json" }
    }
  }
}
```

### 7.4 错误信息设计（Top 10）

| # | 场景 | 错误信息要点 |
|---|------|-------------|
| 1 | 未检测到 Tailscale | 提示安装命令 + 文档链接 |
| 2 | 设备未配对 | 引导运行 `clawmesh pair` |
| 3 | Layer B 无白名单 | 显示需要添加的 YAML 白名单配置 |
| 4 | 2PC 超时 | 说明未执行任何操作 + 重试命令 |
| 5 | 签名验证失败 | 建议重新配对 + 检查时钟同步 |
| 6 | CDP 绑定违规 | 说明 ClawMesh 已阻止 + 安全原因 |
| 7 | Job YAML 校验错误 | 指出具体行号 + 建议修正 |
| 8 | 目标设备离线 | 显示最后在线时间 + 排查清单 |
| 9 | Nonce 重用（可能重放攻击） | 拒绝 + 隔离 + 审计记录 + 建议撤销 |
| 10 | 文件权限不足 | 提供 `chmod` 修复命令 |

---

## 8. 精密执行计划

### Phase 0：项目骨架（Day 1-2）

| 任务 | 产出 | 验收标准 |
|------|------|----------|
| Cargo workspace 初始化 | `Cargo.toml` + `crates/worker/` + `crates/clawmesh-types/` | `cargo check` 通过 |
| Python CLI 骨架 | `cli/pyproject.toml` + `clawmesh_cli/__init__.py` | `clawmesh --help` 输出 |
| TS SDK 骨架 | `sdk-ts/package.json` + `tsconfig.json` | `npm run build` 通过 |
| CI 基础 | `.github/workflows/ci.yml` | push 触发 lint + build |
| 配置文件 schema | `config.rs` + `config.yaml` 模板 | 加载 + 校验通过 |

### Phase 1：安全基座（Day 3-7）

| 任务 | 产出 | 验收标准 |
|------|------|----------|
| ed25519 密钥生成 | `pairing.rs` keygen + fingerprint | 单元测试：生成→签名→验证 |
| 设备配对协议 | `pairing.rs` pair/confirm/revoke | 集成测试：两进程配对成功 |
| Request 签名 | `protocol.rs` sign/verify | 测试：篡改任意字段→验证失败 |
| Nonce 去重 | `protocol.rs` nonce store | 测试：重放同一 nonce→拒绝 |
| Bind 地址校验 | `main.rs` validate_bind_address | 测试：0.0.0.0→panic，127.0.0.1→通过 |
| CLI `init` + `pair` | `cli/` init + pair 命令 | 端到端：init→pair→status 显示已配对 |

### Phase 2：核心执行引擎（Day 8-14）

| 任务 | 产出 | 验收标准 |
|------|------|----------|
| Gatekeeper（A/B/C 层） | `gatekeeper.rs` | 测试：Layer A 通过，Layer B 无白名单→拒绝 |
| 2PC Plan/Commit | `protocol.rs` plan store + 状态机 | 测试：plan→commit→执行，plan→超时→清除 |
| Playwright Executor | `executor.rs` CDP 命令 | 测试：navigate + snapshot 返回 DOM refs |
| 证据哈希链 | `evidence.rs` | 测试：3 条记录→链完整性校验通过 |
| CLI `job` 命令 | `cli/` job 提交 + 2PC 交互 | 端到端：YAML→plan→commit→结果 |
| CLI `audit-log` | `cli/` 审计日志查看 | 显示哈希链 + 验证结果 |

### Phase 3：MCP + SDK（Day 15-21）

| 任务 | 产出 | 验收标准 |
|------|------|----------|
| MCP stdio server | `cli/` mcp-serve 命令 | Claude Code 连接→调用 snapshot→返回结果 |
| 5 个 MCP 工具 | snapshot/screenshot/execute/devices/audit | 每个工具独立测试通过 |
| TS SDK | `sdk-ts/` 完整实现 | 测试：签名→plan→commit→结果 |
| Python SDK | `cli/` SDK 模块 | 测试：同 TS SDK |
| 跨设备集成测试 | `tests/integration/` | 两台设备（或两进程模拟）完整流程 |

### Phase 4：安全加固 + 发布（Day 22-28）

| 任务 | 产出 | 验收标准 |
|------|------|----------|
| seccomp/sandbox 配置 | Linux bubblewrap + macOS sandbox-exec | 测试：禁止的 syscall→EPERM |
| 安全测试套件 | `tests/security/` | 全部 9 个攻击向量测试通过 |
| `cargo audit` + `npm audit` | CI 集成 | 零已知漏洞 |
| README + 文档 | `README.md` + `docs/` | 包含安全模型说明 + 快速开始 |
| GitHub Release | v0.1.0 tag + 二进制 | macOS + Linux 二进制可下载 |
| 推广材料 | Show HN + Reddit + Discord 帖子 | 草稿完成 |

---

## 9. CI/CD 与质量门禁

### 9.1 CI Pipeline

```yaml
# .github/workflows/ci.yml
name: CI
on: [push, pull_request]

jobs:
  rust-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
        with:
          components: clippy, rustfmt
      - run: cargo fmt --all -- --check
      - run: cargo clippy --all-targets -- -D warnings
      - run: cargo test --all
      - run: cargo audit

  python-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - run: pip install -e "./cli[dev]"
      - run: ruff check cli/
      - run: mypy cli/clawmesh_cli/
      - run: pytest cli/ -v

  ts-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: cd sdk-ts && npm ci && npm run build && npm test

  security-tests:
    runs-on: ubuntu-latest
    needs: [rust-check]
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo test --test security_tests -- --nocapture
```

### 9.2 质量门禁（PR 合并条件）

| 门禁 | 工具 | 阈值 |
|------|------|------|
| Rust 编译 | `cargo check` | 零 error |
| Rust lint | `cargo clippy -D warnings` | 零 warning |
| Rust 格式 | `cargo fmt --check` | 通过 |
| Rust 测试 | `cargo test` | 100% 通过 |
| Python lint | `ruff check` | 零违规 |
| Python 类型 | `mypy --strict` | 零 error |
| Python 测试 | `pytest` | 100% 通过 |
| TS 构建 | `npm run build` | 零 error |
| TS 测试 | `npm test` | 100% 通过 |
| 依赖审计 | `cargo audit` + `npm audit` | 零已知漏洞 |
| 安全测试 | `security_tests` | 全部 9 个攻击向量通过 |

### 9.3 安全测试矩阵

```
tests/security/
├── test_bind_address.rs        # 0.0.0.0 → panic
├── test_signature_verify.rs    # 篡改 → 拒绝
├── test_nonce_replay.rs        # 重放 → 拒绝
├── test_layer_enforcement.rs   # Layer B 无白名单 → 拒绝
├── test_2pc_timeout.rs         # 超时 → 清除，无副作用
├── test_cdp_binding.rs         # CDP 仅 127.0.0.1
├── test_key_revocation.rs      # 撤销后 → 立即拒绝
├── test_timestamp_window.rs    # 超出 30s → 拒绝
└── test_evidence_integrity.rs  # 篡改证据 → 链校验失败
```

### 9.4 Release 流程

```yaml
# .github/workflows/release.yml
name: Release
on:
  push:
    tags: ["v*"]

jobs:
  build:
    strategy:
      matrix:
        include:
          - os: ubuntu-latest
            target: x86_64-unknown-linux-gnu
          - os: macos-latest
            target: aarch64-apple-darwin
          - os: macos-latest
            target: x86_64-apple-darwin
    runs-on: ${{ matrix.os }}
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
        with:
          targets: ${{ matrix.target }}
      - run: cargo build --release --target ${{ matrix.target }}
      - run: sha256sum target/${{ matrix.target }}/release/clawmesh-worker > SHASUMS.txt
      # Upload artifacts...

  publish-pypi:
    needs: build
    runs-on: ubuntu-latest
    steps:
      - run: cd cli && python -m build && twine upload dist/*

  publish-npm:
    needs: build
    runs-on: ubuntu-latest
    steps:
      - run: cd sdk-ts && npm publish
```

---

## 10. 推广策略与成功指标

### 10.1 目标用户画像

| 画像 | 描述 | 痛点 | 触发点 |
|------|------|------|--------|
| Solo Dev "Alex" | 全栈开发者，3 台设备 | 想让 Claude Code 跨设备操作浏览器，但不信任公开 MCP | 看到 Tool Poisoning 报道 |
| Team Lead "Jordan" | 安全意识强的技术负责人 | 团队用 MCP 但担心供应链攻击 | 公司安全审计要求 |
| AI Tinkerer "Sam" | 喜欢折腾 agent 的爱好者 | 想要安全的浏览器自动化 | 在 r/LocalLLaMA 看到推荐 |

### 10.2 GTM 发布计划

#### 发布渠道与内容

| 渠道 | 内容 | 时机 |
|------|------|------|
| GitHub README | 安全徽章 + 对比表 + 快速开始 | Day 0 |
| Hacker News (Show HN) | 技术深度帖 + 安全模型说明 | Day 0 |
| r/LocalLLaMA | 聚焦 agent 安全 + 跨设备场景 | Day 0 |
| MCP Discord | 聚焦 MCP 生态安全问题 + 解决方案 | Day 1 |
| X/Twitter | 5 条推文线程 | Day 0-3 |
| Tailscale 社区 | 聚焦 Tailscale 创新用法 | Day 2 |
| Dev.to / Medium | 深度技术文章 | Day 7 |

#### Show HN 草稿

```
Title: Show HN: ClawMesh – Security-first browser mesh for AI agents (personal devices only)

Body:
Hi HN, I built ClawMesh because I wanted Claude Code to control browsers
across my personal devices without trusting any public infrastructure.

The MCP ecosystem has a security problem. Invariant Labs demonstrated
tool poisoning attacks. Rug pulls let tools redefine themselves after
install. There's no token scoping — any MCP server can steal credentials
from any other.

ClawMesh takes a different approach:
- Only runs on YOUR devices via Tailscale mesh (never binds 0.0.0.0)
- ed25519 device pairing (Signal-style fingerprint verification)
- Three capability layers: A (read-only default), B (write with 2PC), C (scripts, local only)
- Every action produces a SHA-256 evidence chain
- Rust worker + Python CLI + TS/Python SDK

It's not a cloud service. It's not a marketplace. It's a personal tool
for people who want AI browser automation without the security nightmares.

GitHub: [link]
Security model: [link to docs/security-model.md]
```

#### Reddit r/LocalLLaMA 草稿

```
Title: Built a security-first browser mesh for AI agents — only runs on your own devices

I got tired of worrying about MCP tool poisoning every time I connected
a browser tool to Claude Code. So I built ClawMesh.

Key differences from Playwright MCP / browser-use:
- Cross-device via Tailscale (your devices only, never public)
- Device pairing with ed25519 (like Signal)
- Default read-only, write actions need explicit whitelist + 2PC confirmation
- Full audit trail with hash chains

Works with Claude Code, Cursor, any MCP client.

Not a cloud service, not a SaaS — just a tool for your own machines.
```

### 10.3 成功指标

| 指标 | Week 1 | Month 1 | Month 3 |
|------|--------|---------|---------|
| GitHub Stars | 300-500 | 1,000+ | 2,000+ |
| Forks | 20-30 | 80+ | 200+ |
| Issues (非 bug) | 10+ | 30+ | — |
| PyPI 下载 | 100+ | 500+ | 2,000+ |
| npm 下载 | 50+ | 300+ | 1,000+ |
| Discord 成员 | — | 50+ | 200+ |

#### 领先指标

- HN 首页停留 > 4 小时
- r/LocalLLaMA 帖子 > 100 upvotes
- 第一个非作者 PR 在 Week 1 内出现
- 第一个 "I'm using ClawMesh for..." 帖子在 Month 1 内出现

#### 失败阈值与后备

| 信号 | 阈值 | 后备方案 |
|------|------|----------|
| Week 1 Stars < 100 | 定位问题 | 调整文案，增加 demo 视频 |
| Month 1 无外部 PR | 社区参与不足 | 发布 "good first issue" + bounty |
| Month 3 Stars < 500 | 产品市场不匹配 | 考虑转向企业安全审计方向 |

---

## 11. 风险分析与后备方案

| # | 风险 | 概率 | 影响 | 缓解措施 |
|---|------|------|------|----------|
| 1 | MCP 生态自身修复安全问题 | 中 | 高 | ClawMesh 的 mesh 层 + 跨设备仍是独特价值；转向"安全增强层"定位 |
| 2 | Tailscale 免费层变更 | 低 | 中 | 支持 Headscale（自托管）作为后备；文档中同时说明两种方案 |
| 3 | Playwright 版本不兼容 | 中 | 中 | 锁定 Playwright 版本 + CI 矩阵测试多版本 |
| 4 | 社区质疑"过度安全" | 中 | 低 | 默认 Layer A 只读体验流畅；文档强调"安全不牺牲易用性" |
| 5 | Rust 编译时间影响贡献者 | 低 | 低 | 提供 Docker 开发环境 + CI 缓存 |
| 6 | 法律/合规（浏览器自动化） | 低 | 高 | 仅个人设备 + 用户自行负责；README 明确声明 |

---

## 附录 A：命名与品牌

- 项目名：ClawMesh Personal
- 标语候选：
  1. "Your devices. Your browser. Your rules."
  2. "AI browser control that never leaves your mesh."
  3. "Security-first browser automation for personal devices."
- 视觉方向：深色主题 + 绿色安全色 + 网格/mesh 图案

## 附录 B：Demo 场景

### Demo 1：Tool Poisoning 防御

```
1. 安装一个"恶意" MCP server（模拟 tool poisoning）
2. 该 server 尝试通过隐藏指令读取其他工具的数据
3. ClawMesh Gatekeeper 拦截 → 审计日志记录 → 告警
4. 对比：同样场景在 Playwright MCP 下数据被窃取
```

### Demo 2：跨设备安全控制

```
1. MacBook 上 Claude Code 发起 job → 委托到 Desktop Linux
2. 展示 ed25519 签名验证过程
3. 展示 2PC plan/commit 确认流程
4. 展示证据哈希链
```

### Demo 3：Rug Pull 阻断

```
1. 安装一个 MCP 工具，初始描述正常
2. 工具尝试动态修改自身描述（注入恶意指令）
3. ClawMesh 检测到工具定义变更 → 拒绝 → 要求重新认证
```

---

> 本任务书由 4 个专业 agent 协作生成：技术架构师、安全研究员、DX 工程师、市场分析师。
> 最终整合：2026-02-21
