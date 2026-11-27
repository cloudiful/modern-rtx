# 图片存储（磁盘 + SQLite 引用）

本文件描述持久化后端（`--database`）中消息图片的落盘方式、兼容迁移、故障边界、
备份与部署限制。内存后端（不传 `--database`）不适用本文：它把字节留在内存里，
进程退出即丢失。普通文件（`message_files`）走完全相同的机制，目录是数据库同级
的 `files/`、key 后缀是 `.bin`、以 `file_name` 取代 `content_type`；本文的写入
原子性、key 校验、缺失/孤儿语义与备份规则对两种附件同样成立。

## 1. 存储布局

启用 `--database PATH` 时：

```
<database 所在目录>/
  <name>.db                SQLite 主文件
  <name>.db-wal            WAL（运行时）
  <name>.db-shm            共享内存索引（运行时）
  images/                  图片字节（默认位置）
    <32 位小写十六进制>.img
```

- 默认图片目录是数据库文件同级的 `images/`，普通文件目录是同级的 `files/`。
  图片目录可用 `--images-dir DIR` 改到别处（文件目录暂无独立开关）；此时数据库
  与目录仍属于**同一个备份单元**，必须一起备份、一起恢复。
- 数据库的 `message_images` 表只保存引用与元数据，不保存新的图片字节：

  | 列 | 含义 |
  | --- | --- |
  | `message_id` | 主键，外键到 `messages(id)`，`ON DELETE CASCADE` |
  | `content_type` | 已经校验的可打印短 ASCII 媒体类型 |
  | `byte_len` | 唯一真实的字节长度（`1 .. 2^32-1`） |
  | `storage_key` | `images/` 下的相对文件名，或 `NULL`（旧版内联行） |
  | `bytes` | 旧版内联字节，或 `NULL`（落盘行） |
  | `created_at` | 首次写入时间 |

  `storage_key` 与 `bytes` 恰有一个非空（schema `CHECK`），所以一行不可能同时
  声称“有文件”和“有内联字节”，空文件也不会被误认为缺失文件。

## 2. 生成标识与路径安全

- `storage_key` 由服务端生成：`UUIDv4` 的 32 位小写十六进制 + `.img`，
  **不**来自消息 id、RTX 文件名、传输字段或任何请求输入。
- 读取时先严格校验形状（36 字符、32 位小写十六进制、后缀 `.img`），
  再与图片目录拼接。`../`、路径分隔符、绝对路径、大写十六进制或其他后缀
  一律拒绝，因此被手工篡改的数据库行无法越出目录。
- 读取用 `symlink_metadata` 拒绝符号链接与非普通文件：目录由服务端独占，
  其中出现的符号链接只能是被人放置的，跟随它可能把主机任意文件当作图片返回。
- 存在的残余风险：`symlink_metadata` 与实际 `read` 之间仍有极小的 TOCTOU
  窗口；能写图片目录的攻击者已经等价于能改数据库，本层只保证“正常路径 +
  被篡改行”不会逃逸。

## 3. 写路径（原子、有界、可取消）

1. 校验媒体类型（非空、≤255、全部可打印 ASCII，避免响应头注入）。
2. 校验长度：`1 ..= 32 MiB`（`MAX_STORED_IMAGE_BYTES`，与网关入站内联上限
   一致）。空图片与超大图片直接拒绝，不写任何文件。
3. 在图片目录内 `create_new` 一个唯一临时文件，写入、`sync_all`，再 `rename`
   到最终 key，最后尽力同步父目录项（见下）。**文件先于数据库行提交**，所以已
   提交的引用永远指向完整文件。
4. 数据库事务内检查消息存在、检查是否已有图片；已有则直接返回（first image
   wins），不产生文件、不覆盖旧文件。
5. 插入引用行并更新 `messages.image_content_type/byte_len`，然后提交事务。
6. 只有插入成功后才 `claim` 文件；插入前失败或请求取消会在 `Drop` 中删除本流程
   写出的临时/最终文件。文件在 **commit await 之前** `claim`，因此提交期间被取消
   也不会删掉可能已被引用的文件；代价是提交结果不确定时可能留下孤儿文件。

带图片的新消息走 `insert_message_with_attachment`：消息行、引用行与元数据在**同一个事务**里，
图片同样先落盘并在提交前 `claim`。任一环节失败都不写任何行，因此不存在“声明有图
但取不到字节”的消息，幂等键也没有被占用，重试是全新写入。普通文件消息走同一
函数，规则相同。

目录项持久性（明确边界）：

- 文件**内容**在写完后就 `sync_all`，所有平台一致；
- Unix 上重命名后对父目录做 `fsync`（`spawn_blocking` 中的尽力调用）；
- Windows 的 `std` 没有可移植的目录 `fsync`，该步骤为空操作，因此 **不** 对
  Windows 上的重命名目录项做掉电耐久性保证，取决于文件系统。本仓库也**没有**
  真实断电测试，只验证进程内失败与取消。

由此得到的崩溃一致性：

- 数据库已提交 ⇒ 文件内容一定已同步并可见（目录项耐久性见上述平台边界）；
- 进程在提交前崩溃 ⇒ 最多留下一个**未被引用**的临时或最终文件（孤儿），
  不会被任何消息读到；
- 中断的写入不会留下“半张图片”被已提交行引用。

## 4. 旧数据兼容（migration 0007）

migration `0008_image_storage.sql` 重建 `message_images` 表时，把 0007 的内联
BLOB 原样复制到新表（`storage_key = NULL`、`bytes` 保留），因此：

- 升级本身不丢任何字节；
- 升级后即使磁盘目录还不可写，读取仍走内联回退，图片可用；
- 每次打开持久化 store 时，会**逐行**迁移内联行：先只读 `(message_id, byte_len)`
  元数据（每轮 1 行，keyset 分页），长度超过 32 MiB 的行直接跳过并保持内联可读；
  只有长度在界内时才读取该**单行**字节、写文件并同步，再用
  `UPDATE ... WHERE storage_key IS NULL` 写入引用并清空 `bytes`。因此峰值内存
  最多为一张界内图片，而不是一批可能巨大的旧 BLOB。任何一步失败都保留内联字节，
  只记录告警，下次启动重试；超大行不会阻塞启动。
- 内存 SQLite（测试）与内存后端继续内联保存，因为没有可写的持久目录。

## 5. 读取 / 缺失 / 孤儿语义

- 行存在且 `storage_key` 有值：读取文件，校验长度与 `byte_len` 完全一致后返回。
- 文件缺失、不可读、不是普通文件、长度不符：返回 `StoreError::ImageUnavailable`，
  HTTP 层映射为 `500` 并记录错误；**不会**删除数据库引用，也**不会**把它伪装成
  `404`，避免把部署故障误报成“消息没有图片”。
- 行存在但 `bytes` 为空且无 `storage_key`：同样视为不可用（schema 已禁止）。
- 孤儿（没有数据库引用的文件）与残留临时文件：服务端**从不自动删除**。
  这是刻意的安全取舍：自动清扫可能在并发/恢复中误删仍被引用的数据。需要回收
  时由运维在停机后核对 `message_images.storage_key` 与目录内容后手动处理。

## 6. 备份与恢复

图片字节与数据库引用必须被视为一个整体：

1. **停机备份（推荐）**：停止 server（或至少确保没有写入），确认 WAL 已
   checkpoint（干净退出时 SQLite 会删除 `-wal`/`-shm`），然后一起复制：
   - `<name>.db`（若仍在运行则连同 `-wal`、`-shm` 三个文件）
   - `images/` 整个目录
2. **在线备份**：用 SQLite 的一致性快照（备份 API 或 `VACUUM INTO`）导出
   数据库，再复制 `images/`。两次操作之间存在时间差：
   - 快照晚于目录复制 ⇒ 可能引用尚未复制的新文件（恢复到新机器时表现为
     `ImageUnavailable`）；
   - 快照早于目录复制 ⇒ 可能多出孤儿文件（无害，不会自动删除）。
   最稳妥仍是短暂停机或先冻结写入。
3. **恢复**：把数据库和 `images/` 放回同一相对布局（或同时指定
   `--images-dir` 指向备份的目录）。只恢复数据库而不恢复目录会得到可读的
   消息元数据，但图片请求返回 `500`，直到文件被放回。
4. `images/` 与数据库一样含用户内容：按数据库同等级别限制文件权限。

## 7. 部署与容量限制

- `--database PATH` 启用持久化；`--images-dir DIR` 可选，未指定时用
  `<database 目录>/images`。`--images-dir` 必须与 `--database` 一起使用。
- 单张图片上限 32 MiB（`MAX_STORED_IMAGE_BYTES`），与网关入站上限一致；
  消息容量上限仍由 `message_capacity` 控制，图片不单独逐出。
- 目录会在启动时自动创建；创建失败则启动失败（不会静默退回内联，避免
  部署者以为数据已落盘）。
- 并发：同一进程内所有图片写入经过 store 写锁串行化；first image wins 由
  “先查后插 + `ON CONFLICT DO NOTHING` + 行数检查”共同保证，竞争失败者写出
  的文件会立即删除。
- 多进程同时写同一数据库/目录不在保证范围内（与既有持久化限制一致）；
  可能出现孤儿文件，但不会出现被引用却不完整的文件。
- 没有自动清理、保留期或配额策略；磁盘耗尽时写入返回错误，已有图片不受影响。

## 8. 已验证 / 未验证

自动化测试覆盖：

- 落盘 + 关闭重开后的读取（`image_bytes_and_metadata_survive_a_restart`、
  `bytes_live_on_disk_and_survive_a_restart`）；
- 0007 内联数据升级到 0008 的字节保留与启动迁移，以及逐行/超大行边界
  （`a_version_7_inline_image_upgrades_without_losing_bytes`、
  `migration_0007_inline_bytes_stay_readable_and_are_moved_to_disk`、
  `inline_rows_are_migrated_one_by_one_without_losing_any`、
  `an_oversized_inline_row_is_left_inline_and_stays_readable`）；
- 中断/取消写不留文件，拒绝写不产生文件，目录缺失时失败且不重建
  （`a_staged_file_is_removed_unless_claimed`、`a_claimed_file_survives_its_guard`、
  `a_rejected_save_writes_no_file`、`a_missing_images_directory_fails_without_leaving_a_file`）；
- 并发 first-wins（`concurrent_saves_keep_exactly_the_first_image`、
  `the_first_image_is_kept_and_later_calls_do_not_touch_the_file`）；
- 参与者鉴权（既有 `image_bytes_are_served_only_to_participants`，路由未改变）；
- 恶意 key / 缺失文件 / 孤儿与临时文件
  （`a_tampered_reference_cannot_escape_the_images_directory`、
  `a_missing_file_is_reported_without_deleting_the_reference`、
  `an_orphan_or_temporary_file_is_never_deleted_automatically`）。

未验证或明确不保证：

- 真实断电/内核崩溃下 `rename` 与 `fsync` 的耐久性（只验证进程内失败与取消）；
- 多进程共享同一数据库和图片目录的并发正确性；
- 从备份恢复的完整演练；
- 符号链接 TOCTOU 窗口；
- 真实 RTX 图片互通（与登录互通限制一致，本文不构成互通声明）。
