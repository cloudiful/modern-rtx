# 持久化存储（SQLite）

本页面向运维者，说明 server 的持久化层：数据放在哪个文件、每张表存什么、
重启后什么仍然有效、备份与权限要注意什么、以及哪些行为**没有**验证过。
所有内容以当前代码为准（`crates/modern-rtx-server/src/store/`、
`crates/modern-rtx-server/migrations/0001_init.sql`）。本页不声称 Postgres
已可用，也不声称任何旧 RTX 互通已完成。

## 1. 为什么第一阶段选 SQLite

- server 的全部可重启状态（账号、会话、消息、联系人、每账号的旧 RTX
  绑定）都通过一个 `Store` trait 访问。默认后端仍是进程内内存实现
  （不带 `--database` 时行为与以前完全一致）；加
  `--database <路径>` 时切换到 SQLite 持久后端（`src/store/sqlite.rs`）。
- 第一阶段的部署形态是单机、单进程、loopback 本地服务。SQLite 是一个文件，
  无独立服务、无额外运维对象，恰好匹配这个阶段；它是 sqlx 支持的一等
  后端，迁移机制也已就位。
- **Postgres 是计划中但尚不存在的目标**：工作区在 `Cargo.lock` 里已有
  `sqlx-postgres` 依赖（sqlx 的统一门面），但代码中没有任何 Postgres
  后端、连接串或迁移执行路径。见第 8 节。

## 2. 表结构（逐表，对应 `migrations/0001_init.sql`）

迁移 1 共建 5 张表加 2 个索引。连接级 PRAGMA（对池中**每条**连接生效，
不是只对第一条）：`journal_mode = WAL`（单写者、并发读者）、
`foreign_keys = ON`（SQLite 默认关闭外键）、`busy_timeout = 5000` 毫秒
（写者被阻塞时等待而不是立刻失败）。

### accounts — 每账号一行

| 列 | 说明 |
| --- | --- |
| `id` | TEXT 主键，全库的稳定身份标识；sessions/contacts/messages 都引用它 |
| `username` | TEXT，UNIQUE，登录名。当前与 `id` 同值（RTX 账号名同时用作两者），分开存放是为了将来 Web 账号改登录名不必重写消息历史 |
| `display_name` | TEXT，展示名；**从不用作键** |
| `realm` | TEXT；新行只写 `'rtx'`。迁移 1 的 CHECK 仍允许旧库里的 `'demo-rtx'`，这种旧行读取时按 `rtx` 处理，不再有新写入者 |
| `credential_primary` / `credential_secondary` | BLOB，各 CHECK 限定 NULL 或恰好 16 字节。旧协议兼容摘要（selector-1 primary=A+0x24、secondary=A+0xee），见第 6 节 |
| `legacy_opaque_dword` | INTEGER，CHECK 限定 NULL 或 `0..=4294967295`（旧协议回显的不透明双字） |
| `native_enrolled` | INTEGER，CHECK 限定 0/1，默认 0；账号是否已在原生系统激活 |
| `session_suppressed` | INTEGER，CHECK 限定 0/1，默认 0（迁移 0011）；账号级登出后为 1，表示排队发送与后台重连都不得把账号重新登入。它只由新会话的首次使用清除（迁移 0012 的 provisional 会话，见下），因此没被使用的登录令牌不会解除登出 |
| `created_at` / `updated_at` | TEXT，时间戳（见第 4 节） |

### sessions — 在线会话

- `token_digest`：TEXT 主键。**令牌本体从不入库**，存的令牌是小写十六进制
  SHA-256 摘要，所以复制数据库文件不能拿去对 API 重放。按摘要查找是服务端
  唯一的访问路径。
- `account_id`：TEXT，外键 → `accounts(id)`，`ON DELETE CASCADE`。
- `created_at` / `expires_at`：TEXT。
- `provisional`：INTEGER，CHECK 限定 0/1，默认 0（迁移 0012）。凭据登录先写入
  一条 `provisional = 1` 的会话：它不参与鉴权、不算活跃会话，也不阻止账号级
  登出的持久化抑制；客户端首次使用该令牌时，在一个事务里把它置为 0 并清除
  `accounts.session_suppressed`，同一受序列化的步骤还会重新拉起该账号的接收
  路径。同一令牌的并发首次使用都算成功，被撤销或已过期的行则失败。因此没被
  使用的登录令牌只留下一条不可用记录，排队中的旧登出仍然生效。
- 索引 `sessions_by_expiry (expires_at)`：服务于过期清理
  （`DELETE FROM sessions WHERE expires_at <= ?`，范围删除）和"还有没有
  空位"的计数决策（写满即拒绝、从不逐出）。

### contacts — 显式联系人条目

- 每个有向对一行：复合主键 `(account_id, peer_id)` 同时提供唯一性规则和
  按属主前缀扫描的访问路径，本阶段不再建额外索引；反向查询（谁加了我）
  不是服务端会做的查询。
- 两个外键都指向 `accounts(id)` 且 `ON DELETE CASCADE`；另有
  `CHECK (account_id <> peer_id)`（不自我添加）。
- `alias` 可空（本地备注）；`created_at` / `updated_at` 为 TEXT。

### messages — 已接受消息

- `id`：TEXT 主键，即 wire 消息 id；重试命中该行时**原样返回**该行（含
  当时的路由和网关结果，从不重算）。
- `conversation_key`：TEXT，存储侧的规范化会话键——两个参与者 id 按字典序
  排列后用 U+001F 连接，因此与方向无关，双方读同一批行、无需对
  sender/recipient 做 `OR`。**不是** wire 的 `conversation` 字段：每条存储
  消息的 wire `conversation` 仍是协议命名空间。
- `sender_id` / `recipient_id`：TEXT，外键 → `accounts(id)`（无 CASCADE：
  消息是对话历史，不随账号删除而消失）。
- `client_message_id`：TEXT，发送方生成的幂等键。
- `UNIQUE (sender_id, client_message_id)`：**幂等边界**。它的隐式索引同时
  就是 `find_by_client_id`（按发送方+幂等键查重）的查询路径；并且即使两个
  写者同时越过调用方的检查，也不可能插入重复行——这是约束兜底，不只是
  应用层检查。同一键重放相同内容返回已存行，内容不同则报
  `IdempotencyConflict`。
- `route`：TEXT，CHECK 限定 `'native'` / `'legacy_gateway'` / `'legacy_inbound'`。
  路由在选择后**存储**而非重算，重试返回冻结的路由与最终网关结果。
- `legacy_outcome`：TEXT 可空，CHECK 限定 NULL 或网关结果词表（迁移 0004 加
  `'legacy_inbound'` 与 `'received'`，迁移 0009 再加
  `'image_upload_failed'`，迁移 0010 再加 `'pending'`，迁移 0014 再加
  `'file_upload_failed'`）。NULL 即
  not_applicable（native 路由无网关参与）。legacy 路由的消息行与附件在
  **派发之前**一次写入，此时结果列是 `'pending'`；网关返回后由
  `record_gateway_outcome` 只从 `'pending'` 转到实际结果。若进程在派发途中
  结束或结果落盘失败，行保持 `'pending'`：它不对线上作任何声称，同时保住了
  幂等键，重试不会再次发送。
- `created_at`：TEXT。
- `file_name` / `file_byte_len`：可空（迁移 0013）。消息携带普通文件时，
  这里保存发送方命名、已校验为 basename 的显示名与存储字节数，会话查询
  无需第二次读取即可报告 `file`。显示名从不用作路径。
- 索引 `messages_by_conversation (conversation_key, created_at, id)`：会话读
  （`WHERE conversation_key = ? ORDER BY created_at, id`）走这一个索引；
  `id` 作并列时间戳的决胜列，使排序全序化。

### legacy_peers — 通讯录条目（流量与手动共用）

- 复合主键 `(account_id, rtx_wire_id)`；`account_id` 外键
  `ON DELETE CASCADE`；`display_name` 可空；`online` 0/1；`updated_at`。
- 迁移 0006 追加 `source TEXT NOT NULL DEFAULT 'rtx'` 与 `remark TEXT`（可空）。
  升级前已存在的行都是真实流量写下的，默认值把自己归类为 `rtx`；`remark` 为空，
  不编造标签。两者只由应用代码约束（`'rtx' | 'manual'`），迁移保持纯
  `ALTER TABLE`。
- 一条 peer 只有一行。流量 upsert 只刷新 `display_name` / `updated_at`，**不**
  改 `source`、**不**清 `remark`：先手动添加的条目在后来出现流量时仍是
  `manual`，用户备注保留。`rtx` 条目在 API 层只读（改/删返回 409）。
- `remark` 只是本地标签：不上 wire、不参与寻址或路由。
- `rtx_wire_id` 保持 TEXT，因为旧协议接收方字段是分号分隔的不透明 token，把它
  记录成数字等于断言一个未经证实的宽度。

### message_images — 图片引用与元数据

migration 0007 引入内联 BLOB；migration 0008 起，持久化后端把字节写到数据库同级
的 `images/` 目录（或 `--images-dir`），表里只保留服务端生成的 `storage_key`、
`content_type`、`byte_len` 与时间。`storage_key`、`bytes` 恰有一个非空；旧版内联
行在升级时原样保留，可继续读取，并在启动时有界地迁移到文件。first image wins、
原子写入、缺失文件与孤儿语义、备份与限制详见 [`doc/image-storage.md`](image-storage.md)。

带图片的新消息用 `Store::insert_message_with_attachment` 一次提交行与字节：
`messages` 行、`message_images` 行和 `messages.image_*` 元数据在同一个事务里，
图片文件先落盘并在提交前 claim。任一环节失败都不写任何一行，所以不会留下“声明
有图但取不到字节”的消息，同一幂等键的重试仍是全新写入而非内容冲突。

### message_files — 普通文件引用与元数据

migration 0013 引入，结构与 `message_images` 同构（`message_id` 主键、
`file_name`、`byte_len`、`storage_key`/`bytes` 恰有一个非空、时间），因为两种
附件共用同一条 8003 数据面与同一条“已提交的行必指完整字节”的发布规则。差别是
`file_name` 取代 `content_type`：文件保留发送方命名、校验为 basename 的显示名，
图片的媒体类型则由字节魔数决定。出站名在 API 层就限制为 127 个 UTF-16 码元
（8003 上传的长度字段上限）；入站名允许到 255，只作展示与下载，从不重新上传。持久化后端把文件字节写到数据库同级的 `files/`
目录（内存后端内联保存），磁盘 key 由服务端生成（32 位小写十六进制 + `.bin`），
显示名从不出现在路径里。传输 `KEY` 是单次传输的临时秘密：从不入库、从不返回。
写入路径、first-file-wins、缺失与孤儿语义与图片一致。

带文件的新消息同样走 `insert_message_with_attachment` 的原子写；普通文件与图片
互斥，一条消息最多携带一种附件。

### directory_* — 地址簿快照（迁移 0015）

`directory_snapshots`（每账号一行，`account_id` 主键并外键引用 `accounts`）、
`directory_departments`、`directory_members`、`directory_memberships` 与
`directory_sync_state` 保存从 8010 下载并解析出的用户列表。它是**平铺**的：
源文档 `UserList` 只有部门 `id`/`Ver`，没有部门名或父子关系，所以只存归属、
不造树；成员用稳定 `uin` 作为主键的一部分，账号名与显示名保留原始大小写。

五个表的行都由 `account_id` 隔离，两个账号永远看不到彼此的地址簿。一次同步在
一个事务里先删旧的成员归属/成员/部门/快照行再写入新的整套，因此失败会整体
回滚，旧快照保持可读；不存在“写了一半的目录”。`directory_sync_state` 单独存放
是因为首次同步失败时还没有快照可写，它只记录固定的失败码
（`transport`/`timeout`/`protocol`/`container`/`document`/`storage`），
从不保存服务器原始消息、主机名或路径。`syncing` 只是进程内状态、从不入库，
所以重启后不会留下卡在“同步中”的账号；提交前会在账号自己的生命周期闸门内
重新校验，登出或重新绑定不会与写入交错。

读取一律分页（每页最多 100 行，超出直接报错），搜索是对账号名与显示名的
子串匹配，查询里的 `%`、`_`、`\` 会被转义成字面量，绝不当通配符。

## 3. 为什么 trait 是异步的

`AppState` 持有 `Arc<dyn Store>`。trait 里的原生 `async fn` 目前不是
dyn-compatible 的，所以 trait 用 `#[async_trait]` 编写，每个方法返回 boxed
future。SQLite 后端也确实需要异步：sqlx 是异步的，连接池必须被 await，
绝不能在 tokio worker 线程上阻塞。API 层（`routes.rs`/`ws.rs`/`auth.rs`）
因此一路 async 到 `AppState`。

对运维的实际含义：**新增一种后端 = 实现一个 trait**（放在
`src/store/` 下的兄弟模块），再在装配处多一个分支；业务逻辑与 HTTP 层
不感知后端差异。

## 4. 时间戳表示

所有 `*_at` 列是 **TEXT，RFC 3339 UTC，固定宽度、九位小数**，例如
`2026-10-28T09:15:00.123456789Z`。写入用固定格式串编码，读出用 RFC 3339
解析（`store/sqlite.rs`）。

选它的原因：

- TEXT 在 SQLite 和 Postgres 里都可直接读写，不需要任何驱动特有类型——
  这是跨后端可移植性的一部分；
- 固定宽度是**正确性**要求：`ORDER BY created_at, id` 是逐字节比较，宽度
  可变的格式（`...:00Z` 与 `...:00.5Z`）会让字典序不等于时间序；
- wire 展示层不受影响：协议消息上的时间仍由 `state::format_time` 用
  RFC 3339 渲染。

## 5. 迁移策略

- 迁移文件是 `migrations/` 下单调递增编号的 SQL 文件
  （`0001_init.sql`），由 `sqlx::migrate!("./migrations")` 在打开数据库时
  嵌入并执行。已应用版本记录在库内的 `_sqlx_migrations` 表（版本号、
  校验和、结果），因此不需要额外的 `schema_version` 表。
- **已应用的迁移文件永不修改**：sqlx 按校验和检测到被编辑过的已应用
  文件会报错，而不是静默忽略。任何 schema 变更都是新增
  `0002_<描述>.sql`，按编号升序应用。
- 代码里 `store/schema.rs` 的 `SCHEMA_VERSION` 常量须等于 `migrations/`
  中最大的 `NNNN` 前缀，新增迁移时同步更新。
- 重建 `messages` 的迁移（`0003`、`0004`、`0009`、`0010`、`0014`）都采用
  “建新表 + 拷贝 + 改名”。从 `0009` 起还必须先把 `message_images` 复制到临时
  表再 `DROP TABLE messages`：该表的外键是 `ON DELETE CASCADE`，而连接启用了
  `PRAGMA foreign_keys`，直接重建会连带删掉所有已存图片；迁移在重建后把
  图片行恢复回去。`0014` 同样保护 `message_files`。

## 6. 凭据规则与数据库文件的定性

- `accounts` 的两个凭据列只存**恰好 16 字节**的 MD5 派生旧协议兼容材料
  （selector-1 的 primary=A+0x24 与 secondary=A+0xee）。它们**不是密码**，
  不能反推出密码；读取路径按固定长度校验，长度不符即拒绝，也绝不把
  这些字节写入日志或错误消息（`LegacyBinding` 的 `Debug` 输出只报告
  "存在"而不打印内容）。
- 必须理解的结果：**一对存储的摘要本身就足以向旧服务器冒充该账号**。
  旧协议的登录验证用的就是这对兼容摘要——这是它协议设计决定的，在
  该协议内部没有更强的替代方案（服务端接受的是摘要而非密码派生挑战）。
  因此：
  > **这份 SQLite 文件不是"聊天记录 + 账号表"，而是一个凭据库。**
  拿到文件的人可以以其中任一已绑定账号的身份对旧协议服务器发起登录。
  请按凭据的等级对待它（见第 7 节的权限与销毁说明）。

## 7. 运维注意事项

- **WAL 与侧车文件**：启用 WAL 后，磁盘上是三个文件：`<name>.db`、
  `<name>.db-wal`、`<name>.db-shm`。备份必须**三个一起**拷（只拷主文件
  可能丢掉尚未 checkpoint 的事务）；更稳妥的做法是用 SQLite 备份 API 或
  `VACUUM INTO` 生成一致性快照。进程干净退出（或最后一条连接关闭）时
  SQLite 会 checkpoint 并删除侧车文件——server 的 `SqliteStore::close`
  就是这样释放文件的。
- **图片目录是同一个备份单元**：持久化后端把图片字节写在数据库同级的
  `images/`（或 `--images-dir` 指定的目录），文件字节写在同级的 `files/`。
  备份/恢复必须把数据库与两个附件目录一起处理；只恢复数据库会让附件请求
  返回 500，只恢复目录会留下孤儿文件。在线备份的时间差、恢复步骤与限制见
  [`doc/image-storage.md`](image-storage.md)。
- **文件权限**：该目录/文件不应全局可读。Windows 上请确认仅授权账户
  可读；Linux 上建议 `chmod 600`（UMASK 保证新文件不放宽）。结合第 6 节：
  读到文件 = 拿到凭据。
- **删除文件 = 销毁账号与会话令牌**：没有恢复路径，除了你的备份。
  另一方面，这是吊销所有会话的可靠手段（令牌只以摘要形式存在文件里，
  文件没了会话即不可恢复）。
- 容量与逐出策略不变：会话与消息写满即拒绝（`SessionCapacity` /
  `MessageCapacity`），存储层从不静默逐出；上限由启动配置决定，不属
  schema。

## 8. Postgres 路径（可行性与缺口，不是现状）

已具备的条件：

- **SQL 全部局限在 `src/store/sqlite.rs` 一个模块**，业务逻辑与 HTTP 层
  只见 `Store` trait；仓库里没有任何 SQLite 方言 SQL 泄漏到业务代码。
- 时间戳是跨后端可读的 TEXT（第 4 节），`legacy_outcome`/`route`/`realm`
  等枚举存 TEXT 值，无 SQLite 特有类型。
- `Store` 的容量上限、幂等内容比较都是调用方策略，新后端不必复制决策。

尚缺的工作：

- 方言翻译：sqlx 占位符从 `?` 改为 `$1..$n`，`INTEGER` 布尔与
  `BLOB`/`TEXT` 列类型映射需要逐一核对；
- 新增 `store/postgres.rs` 实现 `Store`（第 3 节：一个 trait）；
- 在 Postgres 上跑一份对应迁移（`UNIQUE`、`CHECK`、复合主键与两个索引
  需要改写成 Postgres 语法并验证）。

在此之前，**不存在**任何已验证的 Postgres 部署，也不应声称有。

## 9. 明确未验证项

以下行为当前**没有**测试或验证，不应假设其成立：

- 超出连接池默认行为的多写者并发（未做多进程同时写同一文件的测试；
  应用层有写锁与 `UNIQUE` 约束兜底，但并发场景未测）；
- 写入中途崩溃（断电/kill）的恢复：WAL 的崩溃恢复是 SQLite 的机制，
  本仓库没有针对它的测试；
- 真实 Postgres 后端（第 8 节：尚不存在）；
- 大数据量下的性能（消息/会话容量上限与索引在百万行级的表现未测）。

另外重申：本阶段的 server 登录只接受真实 RTX 账号与口令，但没有 TLS；`--database`
持久化不改变这一边界，也不构成对旧 RTX 服务器互通的声明。
