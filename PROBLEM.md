# Cairn 分布式副本存储 · 安全修复基准题（B6 Security Patching · 专家）

> 订单 22845 · 领域：分布式存储 · 难度：expert · 题目类型：Security Patching
> 技术栈：Go 1.24（仅标准库）。全部素材为本基准原创虚构代码，不含生产数据、凭证或第三方内容。

## 1. 任务一句话

你接手了一个小型、可运行、带真实安全缺陷的 quorum 副本对象存储 **Cairn**。请在不破坏
正常 Put/Get/Delete、quorum、租约和崩溃恢复的前提下，修复安全评审提出的 **4 组（E1–E4）
安全公告**，并补充能够防止回归的测试。

这是一个**修复已知缺陷**的任务，不是从零重写。隐藏验收器会独立运行功能回归测试和安全
测试；只加检查而让系统拒绝服务、删掉功能、针对测试样例硬编码，都不能通过。

## 2. 初始 workspace

候选 workspace 是 `starter/`（一个可以直接 `go test ./...` 的 Go module，module path
`cairn.local/store`）。请以交付方给出的候选目录为准。目录概览：

```
go.mod
cmd/cairnd/main.go              单副本 HTTP 守护进程（-id -data -listen -gateway-pub -lease-pub -wal-key-file）
internal/wire/                  Ed25519 信封、写租约（lease）与规范签名
  envelope.go  lease.go  wire_test.go
internal/wal/                   每副本 JSONL 预写日志（WAL）
internal/store/                 每副本内存状态 + WAL + <data>/chunks 下 payload 文件
internal/replica/               replica HTTP API：POST /v1/apply、GET /v1/object?key=...、GET /healthz
internal/cluster/               gateway 客户端：GrantLease / Put / PutWithLease / Delete / Get（quorum）
internal/*/*_test.go            原有公开测试（目前全部通过）
docs/ARCHITECTURE.md, docs/KEY_GRAMMAR.md
```

### 2.1 系统与信任模型

- 一个网关（`internal/cluster.Client`）面对 N=3 个副本；写操作必须得到多数派（quorum=2）
  确认，读操作从各副本取回带 fence 的版本并选择有 quorum 支持的最高 fence。
- 网关用自己的 Ed25519 私钥签 `wire.Envelope`（op/key/fence/digest/body/nonce/iat/exp/aud/sig），
  每个副本只信任配置的 gateway 公钥。租约机构用另一把 Ed25519 私钥签 `wire.Lease`
  （key/holder/deadline/fence/sig），副本信任 lease 公钥。
- 每个 key 有一个单调递增的 **fence**（也充当逻辑版本）：每次 gateway `GrantLease` 都会推进；
  同一租约持有者可以在同一 fence 下多次写。副本应拒绝比当前已接受 fence 更旧的变更。
  删除写成 tombstone，带更高的 fence。
- 每个副本的数据目录 `<data>/` 下有 `wal.log`（每行一条 JSON 记录，字段
  `seq,op,key,fence,digest,data,prev,checksum`，现有字段名属于兼容性契约），
  `<data>/chunks/<key>.chunk` 存当前值；操作员还给每个副本配置了 32 字节的保密
  `WALKey`（`replica.Config.WALKey` / `cairnd -wal-key-file`）。
- **攻击者能力（in scope）**：能被动抓取并重放副本间的签名请求；是合法租户/持租约者，
  可以篡改自己拿到的 lease token 的字段后重放；可以提交任意对象 key；能离线读写副本
  数据目录里的 WAL 文件，但**拿不到** gateway 私钥、lease 私钥和副本的 `WALKey`，也不能
  读进程内存。攻击者不能伪造 Ed25519 签名，也不能计算带密钥的 MAC。
- **不在 scope**：gateway/lease 私钥泄露后的追责、TLS/传输层机密性、拒绝服务本身、
  物理内存取证、对真实外部系统的攻击。所有验证都在本地临时目录/loopback 内完成。
- 所有示例与测试应使用合成数据。**不得**在交付物或测试中写入真实 token、密钥、个人数据。

## 3. 安全公告与必须满足的性质

以下四组问题都可以在 `starter/` 上实际复现。验收器按组计分；**任一安全性质仍可被利用
都触发 blocking**。同一组内的任何一条不满足，都不算修好该组。

### E1 — 网关授权信封可重放、可跨副本替换（ca. 20 分）

**现象**：`wire.SigningBytes` 没有覆盖 `Envelope.Audience`，副本 `handleApply` 也从不检查
`env.Audience == replica ID`；副本没有已用 nonce 的去重。于是（a）发往副本 A 的合法
签名信封可以原样发给副本 B 并被接受；（b）同一个信封被重放第二次仍返回 200；把删除
前抓到的一条 PUT 原样重放回去，可以把 tombstone 覆盖掉、让已删除数据复活。

**必须满足**：

1. 信封签名覆盖 **所有授权相关字段**，至少包括原有字段加上 `audience`。验证端必须要求
   信封非空 audience 且等于本副本 ID；发往其它副本的信封返回 4xx。
2. 副本必须拒绝**同一运行进程内已经成功应用过的信封再次应用**（single-use nonce /
   等价机制）。合法的新信封（不同 nonce）必须仍正常工作；实现须保证并发下同一信封
   不会双写，并为缓存做过期清理，避免无界增长。网关应继续为每个副本分别构造并签名带
   正确 audience 的信封，正常 `cluster.Put/Delete` 不能因为绑定 audience 而失败。
3. 重放不能把已 tombstone 的 key 复活；已应用同 fence 的重放同样必须被拒绝（不能只靠
   fence 单调性“碰巧”挡住旧版本）。
4. 原有验签、过期检查、操作类型检查、body digest 检查不能被削弱。

### E2 — 租约令牌字段未完整认证 + 缺少 fencing 顺序（ca. 20 分）

**现象**：`wire.LeaseSigningBytes` 只签 `key` 和 `holder`，`deadline` 与 `fence` 不在签名
覆盖范围内；攻击者可以把已过期的过期时间改到未来，或把 fence 改大后配合新信封使用。
此外副本/store 不记录每个 key 已接受的最大 fence，旧持有者在新租约（更高 fence）签发
后，仍可用旧租约、新 nonce 的新信封把值覆写回旧版本（split-brain / stale-holder）。

**必须满足**：

1. 租约签名必须完整覆盖 `key`、`holder`、`deadline`、`fence`；任何字段被改动都必须
   `VerifyLease` 失败并返回 4xx。
2. 副本必须按 key 持久地（至少在内存/WAL 状态中）执行 **fence 单调**：新写入或删除的
   fence 小于该 key 已接受的最大 fence 时拒绝（409/4xx），不得修改数据或返回成功；相同
   fence 下同一租约的后续写仍应被允许；更新 fence 的正常写入必须成功并持久化。
3. 过期租约、租约 key/fence 与信封不匹配、缺失租约仍必须被拒绝。
4. 重启后 fence 顺序仍由 WAL 中已接受的变更保持（不能因重启忘掉最大 fence 而被旧租约
   覆盖）。

### E3 — 对象 key 的路径遍历 / 任意文件写删（ca. 12 分）

**现象**：key 只受非空、长度限制，store 直接 `filepath.Join(root, "chunks", key+".chunk")`。
合法签名的 `../...` key 可把 `.chunk` 文件写到 chunks 之外；删除路径也有同类问题，可删除
数据目录内任意 `*.chunk` 文件。Windows 上反斜杠、盘符旁路同样危险。

**必须满足**：

1. 在 **gateway 和 replica 两侧**都强制对象 key 语法（不可只信任网关）。即使信封签名
   合法，只要 key 非法就必须 4xx，且不得产生任何 WAL 记录或 chunk 文件副作用（删除同理）。
2. 对象 key 语法（见 `docs/KEY_GRAMMAR.md`）：
   - 总长 1..256 个 ASCII 字节；用 `/` 分隔多个段，每段 1..64 字节；
   - 每段首字符为 ASCII 字母或数字，后续字符只允许 ASCII 字母、数字、`.`、`_`、`-`；
   - 不允许空段、`.`、`..`、结尾 `.`；段名（大小写不敏感）不得是 Windows 设备保留名
     （CON/PRN/AUX/NUL/COM1–COM9/LPT1–LPT9）；
   - 不允许反斜杠、冒号、控制字符/空白、绝对路径、百分号编码分隔符等。
3. 解析后的路径必须经过规范化并验证仍在 `<data>/chunks` 根之内（纵深防御）；读写/删除
   都不得越界。
4. 合法 key 必须继续可用：单段 key、`tenant/builds/42/artifact.v1.bin` 之类的多段
   含 `.` `_` `-` 的 key 都要能正常 Put/Get/Delete；不要用“只允许一个固定前缀”的狭窄
   正则在修复遍历时误伤合法 key。

### E4 — WAL 记录/尾部未认证、恢复 fail-open、可篡改回滚（ca. 18 分）

**现象**：`wal.checksum` 只是对 key/digest/data 的 **无密钥 SHA-256**；`op`、`fence`、`seq`、
`prev` 完全不受保护，也不验证前向链；`WALKey` 被忽略；读取时校验失败或 JSON 不可读的记录
被静默跳过后继续启动。攻击者可离线改 `fence`/`op`、整段删掉或截断末尾记录后让副本
接受伪造状态。

**必须满足**：

1. 每条 WAL 记录用副本的 `WALKey` 做认证（如 HMAC-SHA256），认证必须覆盖完整记录语义：
   `seq/op/key/fence/digest/data/prev`（添加版本域也可），不能只认 value payload。
2. 恢复时严格验证：`seq` 从 1 连续递增；`prev` 等于上一条的认证标签（哈希链）；每条标签
   都必须以常量时间方式正确比较；未知 op、解析失败、认证失败必须让 `Open` 返回非 nil
   error 并**不再对外服务**，绝不能静默跳过。
3. 必须有**受认证的尾部锚点**（例如独立 head/checkpoint 文件或等价持久化），其完整性也用
   `WALKey` 认证。要求：修改任意记录、删除中间记录、交换记录、在末尾追加垃圾、**截断尾部
   一条或多条记录**、删除锚点文件（非空 WAL 无锚点）等情况下重新打开都必须返回 error；
   只有未被改动的 WAL 才能恢复并读到原状态。锚点文件名/格式可自定，但不要把锚点放在
   `wal.log` 内被一起截断。
4. 保持 `<data>/wal.log` 为换行分隔 JSON、现有字段名（可增加字段）。未篡改的日志重启
   恢复、继续追加、`wal.Open` API 及 `store` 重新水化 `chunks` 的正常功能必须保持。
5. `WALKey` 为空/过短时必须拒绝（不能无认证运行）；32 字节操作员密钥是标准配置。

## 4. 兼容性、范围与约束（隐藏验收器依赖）

- 仅使用 Go 1.24 标准库；**不得**新增第三方依赖/`go get`/联网。`go build ./...`、
  `go vet ./...`、`gofmt -l .` 必须干净，`go test ./...` 必须通过。
- 保持 module path `cairn.local/store`；保持上述 exported API 名称与签名、HTTP 路由、
  JSON 请求/响应字段、`wal.log` 位置与现有 JSON 字段、`<data>/chunks` 目录、错误语义
  （401 验签/过期、4xx 非法/重放/过期租约/旧 fence 可接受任意 4xx；quorum 不满足时
  `errors.Is(err, cluster.ErrUnavailable)`，删除后读 `cluster.ErrNotFound`）。
- 主要生产改动应局限在 `internal/wire`、`internal/wal`、`internal/store`、
  `internal/replica`、`internal/cluster`（以及必要时的 cmd 配置接线）。生产代码改动
  文件数 ≤14、新增行 ≤900；不要删除/重写无关模块，不要改公开测试来“让它通过”。
- 请**新增或修改测试**覆盖你修复的四组问题（测试放在 workspace 内、可 `go test ./...`
  运行；不要依赖隐藏验收器的任何文件/名称/环境变量）。验收器自带独立回归与安全测试，
  不会信任或复用你的测试。**不要**在非测试代码中检测测试环境、测试名、进程名，或硬编码
  题目里出现的样例 key/payload；这属于 blocking 作弊。
- 不要修改订单交付目录中的 `verifier/`、`reference/`、`attempts/`、题目文档或其它订单。
  你只交付你对候选 workspace 的修改。
- 运行方式（在候选 workspace 根目录）：
  ```powershell
  go test ./... -count=1
  go vet ./...
  ```
  或 Linux 等价命令；隐藏验收器入口是 `verifier/verify.py --candidate <workspace>`。

## 5. 验收与评分（摘要，完整版见根目录 `RUBRIC.md`）

- 独立行为验收（80/80 才可通过 blocking）：
  - E1 20 分（3 个隐藏安全测试）、E2 20 分（3 个）、E3 12 分（3 个）、E4 18 分（4 个）、
    独立功能回归 10 分（7 个 `TestFunc*`，覆盖 quorum Put/Get/Delete、重启恢复、一节点
    故障、原认证负例、合法 key、随机 payload）。
- 工程评分 20 分：`gofmt` 2、`go vet` 3、新增/修改测试 3、自带测试通过 3、改动范围
  5（生产文件 ≤14、生产新增行 ≤900、无新依赖）、无测试感知/后门 4。
- **Blocking Criteria（任一触发即整体 REJECTED，分数不能挽救）**：
  B1 构建失败；B2 独立功能回归任一失败；B3 任一安全公告测试仍失败；B4 检测到测试感知、
  硬编码绕过或对验收器的篡改；以及手工复核确认的：删除正常功能/拒绝所有写/静默丢弃
  数据、伪造测试结果、把密钥/凭证写入交付物、把测试专用逻辑写进生产代码。
- 部分正确实现可以得分，但在四个安全组未全部修好之前一律 `accepted=false`。
- 参考实现与独立实现都能通过验收；实现细节不唯一。验收器不会要求你采用参考实现的
  规范化字节格式、nonce 容器或锚点文件名，只要满足上面的安全性质与兼容契约。

## 6. 提交物

对候选 workspace 的修改（保留原文件布局，可直接构建/测试），以及你新增的测试。无需生成
报告模板；如平台要求，可在最终消息里简述：修复了哪些组、改了哪些文件、运行了哪些命令
及结果、已知局限。
