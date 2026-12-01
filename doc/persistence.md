# 持久化存储（PostgreSQL）

本页面向运维者，说明 server 的持久化层：数据放在哪个库、每张表存什么、
重启后什么仍然有效、备份与权限要注意什么、以及哪些行为**没有**验证过。
所有内容以当前代码为准（`crates/modern-rtx-server/src/store/`、
`crates/modern-rtx-server/src/store/postgres/m20261130_103559_initial.rs`）。
本页不声称任何旧 RTX 互通已完成。

## 1. 后端只有 PostgreSQL

- server 的全部可重启状态（账号、会话、消息、联系人、每账号的旧 RTX
  绑定、附件元数据）都通过一个 `Store` trait 访问，运行时后端只有
  PostgreSQL（`src/store/postgres/`，SeaORM 实体 + 显式迁移）。
- **每个运行模式都必须提供 `DATABASE_URL`**：没有内存回退，也没有文件
  回退。缺少该变量时进程在读取任何环境之前就以退出码 2 失败，且不创建
  任何数据库对象、文件或目录。
- 旧的 SQLite 后端（`src/store/sqlite.rs`）、`migrations/*.sql` 与
  `sqlx` 直连依赖都已删除。仓库里不再有 `--database` 开关，也不存在
  `--images-dir`。
- 进程内内存后端只作为测试替身存在：它被 `#[cfg(test)]` 编译进本 crate
  的单元测试，不会出现在发布二进制里，也没有对应的 feature 开关。

## 2. 表结构（对应 SeaORM 实体与初始迁移）

迁移使用 `sea-orm-migration`，表由实体声明生成，应用记录写在库内的
`seaql_migrations` 表里。**schema 不声明任何外键**：引用完整性由应用层
保证，`UNIQUE` 约束仍然存在，作为并发写的兜底。

### accounts — 每账号一行

| 列 | 说明 |
| --- | --- |
| `id` | TEXT 主键，全库的稳定身份标识 |
| `username` | TEXT，UNIQUE，登录名。当前与 `id` 同值 |
| `display_name` | TEXT，展示名；**从不用作键** |
| `realm` | TEXT；只写 `'rtx'` |
| `credential_primary` / `credential_secondary` | BYTEA，可空，各恰好 16 字节。旧协议兼容摘要，见第 5 节 |
| `legacy_opaque_dword` | BIGINT，可空（旧协议回显的不透明双字） |
| `native_enrolled` | BOOLEAN，默认 false；账号是否已在原生系统激活 |
| `session_suppressed` | BOOLEAN，默认 false（账号级登出后为 true） |
| `created_at` / `updated_at` | TIMESTAMPTZ |

### sessions — 在线会话

- `token_digest`：TEXT 主键。**令牌本体从不入库**，存的是摘要。
- `account_id`：TEXT，账号 id。
- `created_at` / `expires_at`：TIMESTAMPTZ。写入前按**微秒**向下取整，
  读取时也是微秒精度：纳秒会被截断，`expires_at` 不会因为一次亚微秒的
  舍入而变宽。
- `provisional`：BOOLEAN，默认 false。凭据登录先写一条 `provisional = true`
  的会话：它不参与鉴权、不算活跃会话，也不阻止账号级登出的持久化抑制；
  客户端首次使用该令牌时，在一个事务里把它置为 false 并清除
  `accounts.session_suppressed`。
- 索引 `sessions_by_expiry (expires_at)`：服务于过期清理与容量决策。

### contacts — 显式联系人条目

- 复合主键 `(account_id, peer_id)`；`alias` 可空；`created_at` /
  `updated_at` 为 TIMESTAMPTZ。
- 一条 peer 只有一行。流量 upsert 只刷新别名与时间戳，**不**改 `source`、
  **不**清 `remark`。

### messages — 已接受消息

- `id`：TEXT 主键，即 wire 消息 id；重试命中该行时**原样返回**该行
  （含当时的路由和网关结果，从不重算）。
- `conversation_key`：TEXT，存储侧的规范化会话键——两个参与者 id 按字典序
  排列后用 U+001F 连接，与方向无关。
- `sender_id` / `recipient_id`：TEXT，账号 id。
- `client_message_id`：TEXT，发送方生成的幂等键。
- 唯一索引 `messages_sender_client_id (sender_id, client_message_id)`：
  **幂等边界**。写入使用 `ON CONFLICT DO NOTHING`，因此即使两个写者同时
  越过调用方的检查，也不会插入重复行——赢家是已存行，输家按同一内容规则
  返回它或报 `IdempotencyConflict`。
- `route`：TEXT，取值 `'native'` / `'legacy_gateway'` / `'legacy_inbound'`。
  路由在选择后**存储**而非重算。
- `legacy_outcome`：TEXT 可空。legacy 路由的消息行与附件在**派发之前**一次
  写入，此时结果列是 `'pending'`；网关返回后由 `record_gateway_outcome`
  **只从 `'pending'` 转到实际结果**，已结算的结果永不被覆盖。
- `created_at`：TIMESTAMPTZ。
- `image_content_type` / `image_byte_len` / `file_name` / `file_byte_len`：
  可空，附件的展示用元数据；附件字节本身不在库里。

### legacy_peers — 通讯录条目（流量与手动共用）

- 复合主键 `(account_id, rtx_wire_id)`；`display_name` 可空；`online` BOOLEAN；
  `source`（`'rtx'` / `'manual'`）；`remark` 可空；`updated_at`。
- 一条 peer 只有一行：流量 upsert 只刷新 `display_name` / `updated_at`。

### message_images / message_files — 附件引用与元数据

- 两张表结构同构：主键是 `message_id`，另有 `content_type` 或 `file_name`、
  `byte_len`、`storage_key` 与时间。**表里没有字节列**：字节在磁盘上，
  表里只有服务端生成的 `storage_key`。
- 磁盘 key 由服务端生成（32 位小写十六进制 + `.img` / `.bin`），显示名
  从不出现在路径里。
- 写入路径：先落盘（临时文件 → flush → rename），再写行，提交前 claim
  文件。写入事务先取 `messages` 表的粗粒度锁（与删除会话路径同一把锁，且总是
  最先取），因此写附件与删会话被串行化：删除完成后消息不会再获得附件引用，
  元数据更新影响 0 行且消息已不存在时整体拒绝。提交（COMMIT）一旦提交出去就
  不再删除字节，因为驱动无法区分"服务器已回滚"与"已提交但应答丢失"；提交之前
  的失败仍会移除未 claim 的暂存文件。因此不会留下"声明有附件但取不到字节"的
  消息，极端的提交失败可能留下一个可人工回收的孤儿文件。first image/file
  wins：同一消息的第二次写入不产生第二个文件。
- 删除消息时，元数据行与磁盘文件一起删除；删除只影响被删消息自己的文件。
- 详情（缺失/损坏文件、备份与限制）见
  [`doc/image-storage.md`](image-storage.md)。

### directory_* — 地址簿快照

`directory_snapshots`、`directory_departments`、`directory_members`、
`directory_memberships` 与 `directory_sync_state` 保存从 8010 下载并解析出的
用户列表。所有行都由 `account_id` 隔离。一次同步在一个事务里先删旧行再写
新行，因此失败会整体回滚，旧快照保持可读；不存在"写了一半的目录"。
读取一律分页（每页最多 100 行），搜索对账号名与显示名做子串匹配，查询里的
`%`、`_`、`\` 被转义成字面量，绝不当通配符。

## 3. 为什么 trait 是异步的

`AppState` 持有 `Arc<dyn Store>`。trait 里的原生 `async fn` 目前不是
dyn-compatible 的，所以 trait 用 `#[async_trait]` 编写，每个方法返回 boxed
future。PostgreSQL 后端也确实需要异步：连接池必须被 await，绝不能在
tokio worker 线程上阻塞。API 层（`routes.rs`/`ws.rs`/`auth.rs`）因此一路
async 到 `AppState`。

对运维的实际含义：**新增一种后端 = 实现一个 trait**（放在 `src/store/`
下的兄弟模块），再在装配处多一个分支；业务逻辑与 HTTP 层不感知后端差异。

## 4. 时间戳表示

所有 `*_at` 列是 **TIMESTAMPTZ**，精度到微秒。写入前向下取整到微秒，
因此同一时刻的两次写入不会因为纳秒尾数而产生不同的排序键；读取时同样是
微秒精度。wire 展示层不受影响：协议消息上的时间仍由 `state::format_time`
用 RFC 3339 渲染。

## 5. 迁移策略

- 迁移是 `src/store/postgres/m20261130_103559_initial.rs` 里的 SeaORM
  `Migration`，由 `sea-orm-migration` 在打开数据库时执行，应用记录写在
  `seaql_migrations` 表里。
- **已应用的迁移永不修改**：任何 schema 变更都是新增一个
  `m<时间戳>_<描述>.rs` 迁移。
- 迁移可以在**任意 schema** 里执行：连接串的 search path 决定它作用在哪个
  schema。测试用的隔离 schema 与正式 schema 因此互不影响。

## 6. 凭据规则与数据库的定性

- `accounts` 的两个凭据列只存**恰好 16 字节**的 MD5 派生旧协议兼容材料。
  它们**不是密码**，不能反推出密码；读取路径按固定长度校验，长度不符即
  拒绝，也绝不把这些字节写入日志或错误消息（`LegacyBinding` 的 `Debug`
  输出只报告"存在"而不打印内容）。
- 必须理解的结果：**一对存储的摘要本身就足以向旧服务器冒充该账号**。
  因此：
  > **这个数据库不是"聊天记录 + 账号表"，而是一个凭据库。**
  > 拿到它的人可以以其中任一已绑定账号的身份对旧协议服务器发起登录。
  > 请按凭据的等级对待它（见第 7 节的权限与销毁说明）。

## 7. 运维注意事项

- **连接串就是钥匙**：`DATABASE_URL` 里通常含有口令。它不写进日志，也
  不写进状态对象；但它会出现在你的 shell 历史、进程环境与 systemd 单元里，
  按凭据对待。
- **附件目录是同一个备份单元**：图片字节在 `<附件根>/images/`，普通文件在
  `<附件根>/files/`。附件根由 `--attachments-dir` 或
  `MODERN_RTX_ATTACHMENTS_DIR` 指定，默认 `data/attachments`。
  备份/恢复必须把数据库与附件目录一起处理；只恢复数据库会让附件请求
  返回"附件不可用"，只恢复目录会留下孤儿文件。
- **文件权限**：附件目录不应全局可读。附件目录里只有消息内容（图片与文件的
  字节），**不含**账号凭据或会话记录：第 6 节说的可重放旧协议凭据在
  PostgreSQL 的 `accounts` 列里，会话令牌在 `sessions` 表里。
- **删除附件文件 ≠ 销毁账号与会话**：删掉附件文件只销毁消息内容，不会销毁
  账号、会话或其中的凭据。账号凭据与会话记录存放在 PostgreSQL 里，并可能
  仍留在数据库备份中；要真正销毁它们，需要单独授权、范围明确的数据库与备份
  处理（以及相应的附件清理）。本仓库不提供、也不代为执行任何删除动作；一旦
  删除，除备份之外没有恢复路径。
- 容量与逐出策略不变：会话与消息写满即拒绝（`SessionCapacity` /
  `MessageCapacity`），存储层从不静默逐出。
- **开发模拟端使用自己的 schema**：模拟端在迁移与播种之前只读地检查所选
  schema，全新 schema 会被事务性地认领并写入一个所有权标记；带该标记的
  schema 允许重启；其他任何 schema 都被拒绝且不做任何写入。普通运行时
  反过来拒绝带该标记的 schema。两边的合成状态与应用状态不会互相污染。

## 8. 明确未验证项

以下行为当前**没有**测试或验证，不应假设其成立：

- 超出连接池默认行为的多进程并发（应用层有行锁、表锁与 `UNIQUE` 约束
  兜底，但更极端的并发场景未测）；
- 写入中途崩溃（断电/kill）的恢复：PostgreSQL 自身的事务恢复是它的机制，
  本仓库没有针对它的测试；
- 大数据量下的性能（消息/会话容量上限与索引在百万行级的表现未测）；
- 提交结果不确定时的附件孤儿清理：保守方向是"宁可留下孤儿文件，也不删除
  可能已被引用的字节"，仓库里没有自动回收器。

另外重申：本阶段的 server 登录只接受真实 RTX 账号与口令，但没有 TLS；
PostgreSQL 持久化不改变这一边界，也不构成对旧 RTX 服务器互通的声明。
