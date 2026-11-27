# Modern RTX

[English](./README.md) · [简体中文](./README.zh-CN.md)

Modern RTX 是一个本地消息演示：包含现代 HTTP/WebSocket 服务端与客户端，以及独立的旧版 RTX
编解码边界。它**不是**原始 RTX 客户端，不是生产服务，也不是兼容层。

推荐入口是**无需 RTX 的开发模拟环境**：依赖安装完成后，运行时不访问 RTX 或任何外部服务。
真实服务器模式单独说明，使用固定旧版端点。

## 快速开始：外部模拟环境（无需 RTX）

只有安装依赖需要联网；依赖来自公开 crates 与公开 npm 包。模拟环境运行时不会连接 RTX
服务器或外部服务。

前置条件：

- Rust stable 与 Cargo。
- Bun（较新的 1.x 版本；锁文件为 format v2）。

```bash
# 仅首次需要联网；锁文件已入库
bun install --frozen-lockfile
cargo fetch --locked
```

在一个终端运行模拟服务端：

```bash
cargo run --locked --offline -p modern-rtx-server --features dev-mock \
  --bin modern-rtx-dev-mock -- --bind 127.0.0.1:8791
```

在另一个终端运行浏览器客户端：

```bash
# bash
VITE_DEMO_API_TARGET=http://127.0.0.1:8791 bun run dev
```

```powershell
# PowerShell
$env:VITE_DEMO_API_TARGET='http://127.0.0.1:8791'; bun run dev
```

打开 `http://127.0.0.1:1420`，使用 `dev-alice`、`dev-bob` 或 `dev-carol` 登录，口令为文档中的
哨兵口令 `dev-mock-sentinel`。界面会明确标记 `DEV MOCK`，并且绝不接受真实 RTX 凭据。

模拟服务端只绑定回环地址，只使用固定合成账号。完整范围、合成目录、环回 8000/8003
传输、故障注入与限制见 [`doc/dev-mock.md`](doc/dev-mock.md)。

### 内存或 SQLite

不带 `--database` 时，所有状态都在内存中，退出即丢失。若要持久化合成状态，给模拟服务端
一个由它自己拥有的数据库：

```bash
cargo run --locked --offline -p modern-rtx-server --features dev-mock \
  --bin modern-rtx-dev-mock -- --bind 127.0.0.1:8791 \
  --database dev-mock.db
```

`dev-mock.db` 及其同级的 `images/`、`files/` 目录属于该模拟环境。模拟服务端会拒绝不是它
创建的数据库；不要把它指向真实服务端数据库。`.db` 已被 Git 忽略。

## 已实现范围

主要产品形态是 Modern RTX 客户端与 Web 应用：Rust 服务端、React 浏览器客户端以及可选的
Tauri 外壳。Linux 侧部署通过内置的 `LiveLegacyGateway` 连接真实 RTX 服务器，已实现文本、
图片、文件与组织目录同步；该真实链路此前已对真实 RTX 服务器验证。`dev-mock` feature
提供合成对端，在本地复用同一套编解码。

| 范围 | 状态 |
| --- | --- |
| 原生 HTTP/WebSocket API 与 React 客户端 | 已实现并有测试 |
| 合成账号之间的原生进程内消息 | 走普通 store/API 路径，已实现 |
| 真实旧版网关（真实 RTX） | 已实现：文本、图片、文件与组织目录同步 |
| 模拟环境的环回 8000 文本会话 | 真实 LOGIN、聊天、心跳与保护编解码，对端在同一进程 |
| 模拟环境的环回 8010 目录 | 真实 info 文件传输与 `UserList` 解析，对端为合成服务 |
| 模拟环境的环回 8003 图片与文件 | 真实上传/下载驱动，对端为进程内文件服务 |
| 8000 `VISITINFO` 模块 RPC | 未覆盖；模拟环境只合成元数据 |
| 8015 离线消息拉取 | 本阶段未覆盖 |
| 真实 RTX 服务器兼容性 | 依据此前的真实链路验证，而非合成模式 |

环回路径只能证明本仓库的编码器与解析器自洽，用于验证本地协议契约，不能作为真实 RTX
客户端或服务器互通的新证据。

## 真实服务器模式（固定端点）

真实服务器模式与外部模拟环境分开，需要可达的 RTX 服务器与真实 RTX 账号。本部署使用固定
端点 `10.1.0.2:8000`，它不是用户可编辑的连接设置。网关实现（文本、图片、文件与组织目录
同步）已完整，并曾对真实 RTX 服务器验证；但不提供生产加固保证。

```bash
cargo run -p modern-rtx-server
```

然后按上面的方式启动客户端，但不要设置 `VITE_DEMO_API_TARGET`（代理默认指向普通回环
服务端口 `8787`）。登录是真实 RTX LOGIN。不要把真实凭据用于开发模拟环境。

## 可选桌面外壳

`apps/desktop/src-tauri` 是精简的 Tauri 2 外壳。其前置条件与 Web 快速开始分开：Tauri 2
以及平台 webview 库（Linux 上为 `webkit2gtk` 与 `rsvg2`）。它有自己的 `Cargo.lock`，
构建时会单独拉取其依赖。外壳是可选的；浏览器客户端足以进行开发。Tauri 标识符保持为
`com.cloud1ful.modern-rtx.demo`。

## 构建、测试与生成 API

```bash
# Rust
cargo fmt --all -- --check
cargo test --workspace --locked --offline
cargo test --workspace --features modern-rtx-server/dev-mock --locked --offline
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo clippy --workspace --all-targets --features modern-rtx-server/dev-mock \
  --locked --offline -- -D warnings

# 前端
bun run typecheck
bun run test
bun run build
bun run check:generated

# API 变更后重新生成原生契约
cargo run -p modern-rtx-server -- --export-openapi protocol/native-openapi.json
bun run generate:api
```

模拟环境只在启用 `dev-mock` feature 时编译；普通构建没有开发路由，也没有
`modern-rtx-dev-mock` 二进制。仓库中的 TypeScript 类型由
`protocol/native-openapi.json` 生成。

## 文档

- [`doc/dev-mock.md`](doc/dev-mock.md) — 无 RTX 模拟环境：账号、环回协议路径、故障、
  持久化与限制。
- [`doc/development.md`](doc/development.md) — 环境准备、离线前置条件、测试、生成文件与
  故障排查。
- [`doc/native-architecture.md`](doc/native-architecture.md) — 组件与信任边界。
- [`protocol/native-protocol.md`](protocol/native-protocol.md) — 原生协议 v1。
- [`protocol/`](protocol/) — 旧版 wire 规范。
- [`STATUS.md`](STATUS.md) — 当前实现状态与限制。

## 限制

- `accepted` 按路由区分：原生路由表示服务端已存储消息，旧版路由表示 RTX 服务器已接受
  帧。两者都不是投递或已读回执，`Received` 同样不是已读回执；模拟对端回执只表示本机
  环回对端已应答。
- 模拟环境仅回环、单进程且未加固，不是生产部署，没有 TLS，不得输入真实凭据。
- 真实旧版网关只面向一个固定旧版端点，不是通用连接管理器；它曾对真实 RTX 服务器验证，
  但不提供生产加固保证。
- 不包含真实 RTX 抓包、账号数据、凭据或专有客户端二进制。

MIT 许可证，见 [`LICENSE`](LICENSE)。
