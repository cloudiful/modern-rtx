# Modern RTX

[English](./README.md) · [简体中文](./README.zh-CN.md)

Modern RTX 是一个本地消息演示：包含现代 HTTP/WebSocket 服务端与客户端，以及独立的旧版 RTX
编解码边界。它**不是**原始 RTX 客户端，不是生产服务，也不是兼容层。

推荐入口是**无需 RTX 的开发模拟环境**：依赖安装完成后，运行时不再访问 RTX。它仍需要一个
PostgreSQL 数据库。
真实服务器模式单独说明，使用登录时提供的旧版 RTX 主机和端口。

## 快速开始：外部模拟环境（无需 RTX）

只有安装依赖需要联网；依赖来自公开 crates 与公开 npm 包。模拟环境运行时不会连接 RTX
服务器，但仍需要一个可达的 PostgreSQL 数据库。

前置条件：

- Rust stable 与 Cargo。
- Bun。根 `packageManager` 字段已固定版本（`bun@1.4.5`）；锁文件为 format v2。

```bash
# 仅首次需要联网；锁文件已入库
bun install --frozen-lockfile
cargo fetch --locked
```

模拟服务端需要一个 PostgreSQL 数据库及其专属 schema。启动前请设置安全占位值；它与专用回归测试 URL
不同。

```bash
# bash
export DATABASE_URL='postgres://user:password@localhost:5432/modern_rtx_dev'
```

```powershell
# PowerShell
$env:DATABASE_URL='postgres://user:password@localhost:5432/modern_rtx_dev'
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

### PostgreSQL

模拟服务端与普通服务端一样把合成状态存在 PostgreSQL，需要 `DATABASE_URL` 以及一个
属于它自己的 schema：

```bash
DATABASE_URL='postgres://user:password@localhost:5432/modern_rtx_dev' \
cargo run --locked --offline -p modern-rtx-server --features dev-mock \
  --bin modern-rtx-dev-mock -- --bind 127.0.0.1:8791 \
  --attachments-dir data/dev-mock-attachments
```

连接串的 search path 所指的 schema 属于该模拟环境：全新 schema 会被写入所有权标记
并认领，已带该标记的 schema 允许重启，其他任何 schema 都会被拒绝且不做任何写入。
不要把模拟服务端指向应用自己的 schema。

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

## 真实服务器模式（真实 RTX 端点）

真实服务器模式与外部模拟环境分开，需要可达的 RTX 服务器与真实 RTX 账号。客户端没有内置的
RTX 端点：构建时必须设置 `MODERN_RTX_HOST`（例如 `rtx.example`），
`MODERN_RTX_PORT` 可选，默认 `8000`。两者都是构建期的 Vite 配置——在启动 Vite 的
shell 中导出，或写入 `apps/desktop/.env.local`——既不是服务端运行时变量，也不是可编辑的
登录控件；没有有效的纯主机名时，登录表单保持禁用并说明需要配置什么。服务端采用登录时
提供的 RTX 主机和端口，并按账号保存。网关实现（文本、图片、文件与组织目录
同步）已完整，并曾对真实 RTX 服务器验证；但不提供生产加固保证。

```bash
cargo run -p modern-rtx-server
```

然后按上面的方式启动客户端，但不要设置 `VITE_DEMO_API_TARGET`（代理默认指向普通回环
服务端口 `8787`），并在该 shell 中导出 `MODERN_RTX_HOST`。登录是真实 RTX LOGIN。
不要把真实凭据用于开发模拟环境。

服务端默认只绑定回环地址。显式传入非回环 `--bind` 可用于有意的远程部署；此时可在
未登录状态下，于页头“服务端地址”输入框中把客户端指向该服务端。远程地址必须使用
`https`：客户端拒绝远程明文 `http` 地址，而服务端自身不带 TLS，因此前面需要放置
TLS 终止代理。

## 可选桌面外壳

`apps/desktop/src-tauri` 是精简的 Tauri 2 外壳。其前置条件与 Web 快速开始分开：Tauri 2
（`tauri` 2.13、`tauri-build` 2.8）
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

## 发布打包

`.github/workflows/release.yml` 构建彼此独立的发布产物，并且只在推送 `v*` 标签时
发布一个带校验和的 GitHub Release。手动 `workflow_dispatch` 只进行校验和构建，不会
创建或改写 Release。GitHub 托管运行需要该仓库的 GitHub 副本；当前 Forgejo 远端没有
这样的镜像，因此尚未在本仓库中实际执行托管工作流或 Windows 原生构建。

构建前所有清单版本必须一致，标签在去掉可选的前导 `v` 后必须与版本完全匹配：

```bash
bun run release:check-version
bun run release:check-version --tag v0.1.0
```

工作流只产出以下三个载荷以及 `SHA256SUMS`：

- `modern-rtx-server-<version>-x86_64-unknown-linux-musl.tar.gz` — 仅含 Linux
  服务端二进制和 `LICENSE`。
- `modern-rtx-server-<version>-x86_64-pc-windows-msvc.zip` — 仅含 Windows 服务端
  可执行文件和 `LICENSE`。
- `modern-rtx-client-<version>-windows-x64-setup.exe` — 未签名的 Tauri 客户端
  NSIS x64 安装程序。仅支持 Windows；不提供 Linux 或 macOS 客户端产物。

服务端归档不包含后端数据库、凭据或前端包。安装程序不进行代码签名，也没有更新器：
Windows SmartScreen 可能提示风险；默认 WebView2 引导程序会在安装时下载运行时，因此
安装需要联网。Tauri 图标来自 Lucide 的 `messages-square`（ISC），其上游许可证通过
`apps/desktop/src-tauri/icons/LICENSE` 随安装程序分发。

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
- 真实旧版网关使用登录时提供的 RTX 主机和端口，并按账号保存，不是通用连接管理器；它曾对
  真实 RTX 服务器验证，但不提供生产加固保证。
- 不包含真实 RTX 抓包、账号数据、凭据或专有客户端二进制。

MIT 许可证，见 [`LICENSE`](LICENSE)。
