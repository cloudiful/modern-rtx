# 模块 RPC 探针端点

本页说明 server 上的 `POST /v1/analysis/module` 端点：它的用途、开关、请求与
响应形状，以及它**不做**什么。

这个端点存在的唯一目的，是**逆向**旧 RTX 服务器的 module RPC：把一条
`0x0c00` 模块请求写进账号已经持有的旧会话，把服务器在窗口期内的回答原样读
回来。它是分析工具，不是产品功能，也不构成“离线消息可用”的结论。

## 1. 开关：默认不存在

端点由环境变量 `MODERN_RTX_MODULE_PROBE` 控制，**只在取值恰好为 `1` 时开启**。
变量在进程启动时读一次（与 `MODERN_RTX_TRACE_INBOUND` 同样的做法），解析后的
布尔值存进 gateway 的 limits 结构，运行期不再读环境。

关闭时路由**根本没有注册**：`POST /v1/analysis/module` 会像任何未知路径一样
落空（`404`），而不是返回一个 `403`。开启时启动日志会打印一行：

```
the module-probe endpoint is enabled: POST /v1/analysis/module rides the account's live session and never deletes anything
```

启动方式（`--database` 与平时一致）：

```bash
MODERN_RTX_MODULE_PROBE=1 cargo run -p modern-rtx-server -- --database ./rtx.sqlite
```

### 探针专用口令

`MODERN_RTX_PROBE_TOKEN` 提供另一个只对**这一个路由**有效的凭据：它让本地实验
不必把浏览器 `localStorage` 里的会话 token 抄出来就能驱动端点。变量同样在启动
时读一次，探针关闭时完全忽略；口令按字节做常数时间比较，不写入日志、不回显、
不出现在任何错误信息里。它不换发会话，也**不能**用于其它任何 `/v1` 路由。

用探针口令调用时，调用者就是**当前持有活的旧会话**的那个账号：恰好一个账号
符合时用它，一个也没有时回答 `409`（与“没有活会话”的提示相同），有多个时回答
`409` 并提示改用普通会话 token——服务端不猜。

```bash
MODERN_RTX_MODULE_PROBE=1 MODERN_RTX_PROBE_TOKEN=... cargo run -p modern-rtx-server
```

设置了该变量时，**不要**把 server 暴露到 loopback 之外。

## 2. 它绝不删除任何东西

命令名以 `DEL_` 开头的请求会被直接拒绝：`400 invalid_request`，报文写明探针
从不删除（“the probe never sends a deletion command”），而且**不会有任何帧被
写到线上**。删除真实消息不可恢复，也不属于本端点的范围。

## 3. 请求与响应

端点和其它 `/v1` 路由一样需要 `Authorization: Bearer <token>`，身份解析完全相
同：发送方身份来自 token，不来自请求体；请求体里的未知字段会被拒绝。

```json
{
  "module": "Tencent.RTX.OrgStruct",
  "command": "GET_ORGSTRUCT_SORT_STRATEGY",
  "recip": 248,
  "receiver": null,
  "timeout_ms": 5000,
  "args": { "MsgID": "{…}" },
  "max_bytes": 512
}
```

- `module`：模块 class，同时写进 body 的 `class` 与 `type` 字段。
- `command`：模块命令，写进 `<RTXCData><Item Key="Command" Type="String">…</Item></RTXCData>`。
- `recip`：可选的一个字节。省略时按**观测值**取默认：`Tencent.RTX.OrgStruct`
  是 `248`（`0xf8`）、`Tencent.RTX.RTXCPro` 是 `92`（`0x5c`）、其余模块（含
  `Tencent.RTX.OffMsgModule`）是 `0`。这些值来自真实抓包，不是推导出来的。
- `receiver`：可选的接收方字面量（花括号 GUID 或账号名）。省略时用调用者自己
  的 RTX 账号名。字面量按接收方字段的规则校验：非空、有界、无 NUL、无 `;`。
- `timeout_ms`：可选，钳制在 `200..=30000`，默认 `5000`。
- `args`：可选的额外属性项，按**书写顺序**紧跟在 `Command` 项之后写成
  `<Item Key="…" Type="String">…</Item>`。`GET_OFFMSG_TXT_EX3` 这类命令需要
  消息身份，例如 `"args": { "MsgID": "{…}", "Sender": "alice" }`。键必须非空、
  不超过 64 字节、无 NUL、无 `;`、无 `<` 和 `>`；值不超过 1024 字节，并按属性
  文档既有的规则做 XML 转义。键没有白名单，任何合式键都接受；`Command` 计入
  总数，一份文档最多 32 项。
- `max_bytes`：可选，钳制在 `128..=65536`，默认 `512`，同时限制
  `plaintext_hex` 与 `plaintext_text` 的长度。

响应：

```json
{
  "sent": { "sequence": 3, "class": "Tencent.RTX.OrgStruct", "recip": 248, "receiver": "…" },
  "replies": [
    { "command_word": "0x0c01", "class": "Tencent.RTX.OrgStruct", "guid": "{…}",
      "command_item": "GET_ORGSTRUCT_SORT_STRATEGY",
      "plaintext_hex": "…", "plaintext_text": "…" }
  ],
  "unrelated": [],
  "status_replies": [ { "command_word": "0x0c00", "status": "accepted" } ]
}
```

- `replies`：与本次探针**相关**的模块回复。判据是载荷带有本次探针的
  `receiver` 令牌，或者载荷里的 class 等于请求的 `module`。
- `unrelated`：两条判据都不满足的模块回复（例如上一次探针迟到的回答）。它们
  照样渲染，只是单独放，不会被静默丢弃。

`class`、`guid`、`command_item` 在载荷里没有对应内容时就不出现在 JSON 里。
`plaintext_hex` 是解密后载荷的十六进制（最多前 `max_bytes` 字节），
`plaintext_text` 是同一段载荷的可打印 UTF-16 渲染。响应里**没有**任何密钥、
种子、摘要或会话 token。

## 4. 它怎么用现成的会话

探针不登录，也不新建连接：它借用账号在正常登录后已经持有的那条旧会话。

1. 路由（带 token）→ `AppState::probe_module` → gateway 的
   `LegacyGateway::probe_module`。
2. gateway 找到调用者**当前绑定**对应的活会话；没有活会话时回答 `409`，报文写
   明账号必须先用真实 RTX 会话登录。
3. gateway 在 writer 锁下分配一个序列号，写出一帧 `0x0c00` 模块请求。这一帧
   **不是**消息：没有为它登记 pending reply，不落库，不产生会话，不触碰任何
   peer。
4. 接收循环把这个账号的入站帧**复制**一份给探针，然后帧本身照常走原来的路
   径：真正的聊天帧在探针窗口期内到达时，仍然被解析、落库并广播为普通消息；
   跳过计数器与没有探针时完全一致。
5. 探针在 `timeout_ms` 窗口内收集帧并解码；**窗口到期是正常的 `200`**，返回
   到目前为止收到的内容，不是错误。

同一台 server 同时只允许一个探针。窗口期内到达的第二个请求得到 `409`；探针结
束、超时或连接被取消时占位都会释放。

## 5. 已知边界

- 端点只在 `MODERN_RTX_MODULE_PROBE=1` 时存在；它是分析工具，不应暴露给不受
  信任的调用方。
- 探针读回的是服务器**实际**回答的内容。回答为空、被拒绝、或只是回显，都不
  能证明服务器实现了对应模块。
- `recip` 等字段的取值来自抓包观测，属于“已知可用”而非“推导正确”；改动它们
  属于实验，而不是修复。
- 本页不声称离线消息、地址簿或任何旧服务器能力已经可用；它只说明怎么在现有
  会话上做一次可复现的观测。
