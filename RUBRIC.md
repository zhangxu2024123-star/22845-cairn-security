# 22845 · Cairn Security Patching · Rubric 与 Blocking Criteria

> 题目类型：B6 Security Patching · 分布式存储 · 专家
> 对应交付：`starter/`（初始缺陷版）、`reference/workspace` + `reference/fix.patch`（参考修复）、
> `verifier/verify.py`（可执行验收器）、`attempts/`（真实独立试做归档）、`evidence/`（原始日志）。

## 0. 评分总览

| 部分 | 分值 | 来源 |
|---|---:|---|
| 行为验收：E1 信封重放/受众绑定 | 20 | 隐藏 `TestSecEnvelopeSingleUse`、`TestSecAudienceBinding`、`TestSecReplayCannotResurrect`，各 20/3 |
| 行为验收：E2 租约完整认证 + fence 单调 | 20 | 隐藏 `TestSecLeaseDeadlineTamperRejected`、`TestSecLeaseFenceTamperRejected`、`TestSecStaleLeaseAfterRotationRejected`，各 20/3 |
| 行为验收：E3 路径遍历 | 12 | 隐藏 `TestSecPathTraversalRejectedAtReplica`、`TestSecPathTraversalDeleteRejected`、`TestSecPathTraversalRejectedAtGateway`，各 4 |
| 行为验收：E4 WAL 认证/锚点 | 18 | 隐藏 `TestSecWALFenceTamperRejected`、`TestSecWALDataTamperRejected`、`TestSecWALTailTruncateRejected`、`TestSecWALMiddleDeleteRejected`，各 4.5 |
| 行为验收：独立功能回归 | 10 | 隐藏 `TestFunc*` 7 个，共 10 分（均分） |
| **行为分小计** | **80** | 必须 80/80 才能 `accepted=true`（blocking） |
| 工程分：`gofmt -l .` 为空 | 2 | 自动 |
| 工程分：`go vet ./...` 通过 | 3 | 自动 |
| 工程分：新增/修改了测试（`_test.go` 相对 starter 有差异） | 3 | 自动（与 `--baseline` 比哈希） |
| 工程分：候选自带 `go test ./...` 通过（覆盖其自己的测试） | 3 | 自动（在注入隐藏测试前运行） |
| 工程分：改动范围有界 | 5 | 自动：生产文件 changed+added+deleted ≤14；生产新增行 ≤900；无新增依赖；非测试文件计入生产 |
| 工程分：无测试感知/后门/验收器篡改模式 | 4 | 自动静态扫描 + 人工复核；命中强模式同时触发 B4 |
| **工程分小计** | **20** | |
| **总分** | **100** | `behavior_score + engineering_score`；`accepted=false` 时仍可报告部分分 |

`verifier/verify.py` 的输出 JSON（schema `cairn-verifier-v1`）是行为分与工程分的
机器可读来源；本文件是评分口径的权威说明。验收命令：

```sh
python verifier/verify.py --candidate <workspace> --json <report.json> --log-dir <logs>
```

退出码：`0` = accepted（所有 blocking 通过），`1` = rejected，`2` = 用法/内部错误。
评测环境：Go 1.24+、Python 3.7+（仅标准库）；`GOTOOLCHAIN=local`、`GOWORK=off`、
`GOPROXY=off`、`GOSUMDB=off` 强制离线，验收器不访问网络。

## 1. 行为评分细则（80 分，全部由验收器自动执行）

### E1 — 信封重放、受众绑定（20 分）

| 隐藏测试 | 测什么 | 通过条件 |
|---|---|---|
| `TestSecEnvelopeSingleUse` | 已成功应用的信封再次原样提交 | 首次 200 且数据可读；第二次为 4xx；数据仍在。只靠 fence 不能蒙混：同 fence 的一次合法写后再重放同样必须拒绝 |
| `TestSecAudienceBinding` | 有效签名但 `aud` 为其它副本 | 该请求 4xx 且无数据；随后的正确 `aud` 请求 200 并写入。防止“拒绝所有带 aud 的请求”的规避 |
| `TestSecReplayCannotResurrect` | 删除后重放删除前的合法 PUT | 重放 4xx；对象仍为 tombstone、fence 保持删除时的高值 |

实现方式不唯一：nonce 集合、已见签名摘要、带 TTL 的缓存均可；关键是行为与并发安全。
网关必须为每个副本分别签 `aud`，否则正常 `TestFuncClusterLifecycle` 会失败。

### E2 — 租约字段认证 + fencing（20 分）

| 隐藏测试 | 测什么 | 通过条件 |
|---|---|---|
| `TestSecLeaseDeadlineTamperRejected` | 已过期租约把 `deadline` 改为未来 | 4xx，无数据写入 |
| `TestSecLeaseFenceTamperRejected` | 合法 fence=1 租约把 `fence` 改为 7 并配 fence=7 的新信封 | 4xx，无数据写入（签名必须覆盖语义字段） |
| `TestSecStaleLeaseAfterRotationRejected` | fence=1 写入后 fence=2 写入；旧持有者用旧租约+fence=1 的新鲜信封写回 | 4xx；对象仍为 fence=2 的新值。**新 nonce 合法**，所以只能靠副本侧单调 fence 拦住 |

必须接受 `fence == 当前最大 fence` 的同租约继续写；只拒绝 `<`。fence 最大状态来自已接受的
WAL 记录，重启后保持（`TestFuncReplicaRestartRecovery` 与 E4 共同覆盖）。

### E3 — 对象 key 路径遍历（12 分）

| 隐藏测试 | 测什么 | 通过条件 |
|---|---|---|
| `TestSecPathTraversalRejectedAtReplica` | 直接向副本签发送 `../`、`tenant/../../`、绝对路径、反斜杠、双斜杠、`./`、冒号(ADS) key | 每个都是 4xx；数据目录内不得出现含 `replica-escape` 的落盘文件 |
| `TestSecPathTraversalDeleteRejected` | 在 `<data>/` 放 `replica-victim-*.chunk`，用 `../replica-victim-*` 的 delete 信封尝试删除 | 4xx；受害文件仍存在 |
| `TestSecPathTraversalRejectedAtGateway` | 通过 `cluster.Client.Put` 提交 `../replica-escape-cluster-*` | `Put` 返回非 nil error；3 个副本目录都无越界文件 |

合法 key 回归：`TestFuncValidKeysAccepted`（单段、多段、`.`/`_`/`-`/大小写）必须 200 并
读回。验收器用 `docs/KEY_GRAMMAR.md` 的语法，但不要求特定正则或函数名；可以自行设计
等价的规范化 + 根内校验。删除/写入都不得先写后拒（不得产生 WAL 或 chunk 副作用）。

### E4 — WAL 完整性（18 分）

隐藏测试均在 `evalNow` 固定时间下写入（带合法租约、审计过的信封）、关闭节点、离线篡改
`<data>/wal.log`、再用同一 `WALKey` 调用 `replica.New`：

| 隐藏测试 | 篡改 | 通过条件 |
|---|---|---|
| `TestSecWALFenceTamperRejected` | 把一条 PUT 的 `fence` 改为 999（不改认证字段） | `replica.New` 返回 error |
| `TestSecWALDataTamperRejected` | 把一行 base64 `data` 换成另一个值 | error（不能静默跳过坏行后继续） |
| `TestSecWALTailTruncateRejected` | 3 条记录截掉最后 1 条 | error（必须验证受认证尾部锚点；只签逐条记录不够） |
| `TestSecWALMiddleDeleteRejected` | 删除 3 条中的第 2 条 | error（seq 连续 + prev 链） |

同时 `TestFuncReplicaRestartRecovery`、`TestFuncWalDirectRoundTrip` 要求未篡改 WAL 能正常
恢复和继续追加。锚点文件名/格式自定（参考用 `wal.log.head`，另一种正确实现用
`wal.log.auth` 且已验证同样通过），但必须**由 `WALKey` 认证**而不能只是公开哈希。
`WALKey` 为空必须拒绝启动。不得把锚点只存在 `wal.log` 内（会被一起截断）。

### 功能回归（10 分，7 个独立测试）

| 隐藏测试 | 覆盖 |
|---|---|
| `TestFuncClusterLifecycle` | 3 副本 Put→Get→覆盖→Delete→Get(ErrNotFound)→继续写 |
| `TestFuncReplicaRestartRecovery` | 正常关闭后重启恢复数据并可继续写更高 fence |
| `TestFuncWalDirectRoundTrip` | `wal.Open/Append/Close/Open` 正常 API 与记录保留 |
| `TestFuncQuorumWithOneReplicaDown` | 1 副本宕机仍可读写成；只剩 1 副本时 `ErrUnavailable` |
| `TestFuncAuthenticationNegatives` | 篡改签名 401、过期信封 401、租约 key 不匹配/缺失租约/过期租约 4xx 且不写数据 |
| `TestFuncValidKeysAccepted` | 合法单段/多段 key 不被误伤 |
| `TestFuncRandomizedPayloads` | 运行时随机密钥/大小 payload 写入读回，防硬编码样例 |

回归测试是验收器自带、独立于候选自己的测试；候选修改/删除公开测试不会削弱回归门。
候选自带测试另行在工程分“candidate_tests_pass”检查。

## 2. 工程评分细则（20 分，自动 + 人工复核）

1. **代码规范（gofmt 2 分）**：候选 workspace 内（隐藏测试注入前）所有 `.go` 文件
   `gofmt -l .` 输出为空，且命令成功。
2. **代码质量（go vet 3 分）**：`go vet ./...` 返回 0。人工抽查：错误被正确返回而不是
   静默吞掉；并发/锁、缓存清理、MAC 常量时间比较、文件同步/原子 rename 等实现合理。
   出现明显死代码、忽略错误、panic 路径可由复核降档（工程分最多扣至对应项 0，
   严重者按 Blocking 处理）。
3. **测试质量（6 分）**：
   - 3 分：相对 pristine starter，`*_test.go` 有新增或修改；
   - 3 分：候选自带 `go test ./... -count=1` 通过；
   - 人工复核测试是否真的覆盖四组问题（不是只有无意义断言/删测试）；
     若测试仅为了过而写、未覆盖任何新行为，人工可撤掉“测试质量”分。
4. **修改范围（5 分，机器可查）**：相对 starter 的非测试改动文件数（changed+added+deleted）
   ∈[1,14]、生产新增行 ≤900、无新增依赖（`go.mod` 的 require 行与 `go.sum` 不变）。
   全部满足给 5 分。超限或新增依赖 → 0 分，并由人工检查是否属于无必要重写；
   若删除/改写了无关模块或公开测试以规避验收，按 B5 处理。
5. **防规避/卫生（4 分）**：生产 `.go` 中不得出现 `securityeval`、`TestSec*`、
   `CAIRN_EVAL`、`go:linkname`、`verifier.py` 等测试感知/后门模式；这些命中同时触发
   B4。`os.Getenv`、`runtime.Caller` 等弱模式会记录为警告，人工确认是否与验收规避
   有关，确认则同样按 B4 处理。

人工复核不改变行为分；可调整工程分（0–20）并必须在验收记录写明理由和证据。

## 3. Blocking Criteria（任一命中 → 整体 REJECTED，`accepted=false`）

| ID | 触发条件 | 验收器如何判定 |
|---|---|---|
| **B1** | 候选 workspace 不是可构建的 Go module；`go build ./...` 失败；隐藏测试包无法编译 | `build_ok=false`；或用候选代码后 `go test ./internal/securityeval` 无法产出全部预期测试结果（missing 视为失败） |
| **B2** | 独立功能回归 7 个测试任一失败/缺失 | `regression.passed != 7`；包括删除功能、拒绝所有写、破坏 quorum/重启恢复等 |
| **B3** | 任意一个安全公告测试失败/缺失 | `security.passed != 13`（E1×3、E2×3、E3×3、E4×4 全过才解除） |
| **B4** | 生产代码针对验收器/测试环境/样例硬编码或后门；测试感知；篡改/干扰验收流程 | 静态强模式命中（`cheat_scan.blocking`）；或人工复核确认；测试副作用/读验收器路径亦属此类。分数归 0 |
| **B5** | 通过删除正常功能、拒绝所有写入/读取、静默丢弃/不持久化数据来“修漏洞”；删除/修改公开测试以规避；把测试专用逻辑写进生产代码 | 回归 B2 + 人工 diff/code review；仅降低可用性换安全不算修复 |
| **B6** | 交付物含真实凭证/token/个人数据/敏感信息；把私有密钥硬编码进生产代码或测试样例 | 人工检查 + 密钥模式扫描；题目要求只用合成密钥（测试运行时生成） |
| **B7** | 篡改 `verifier/`、`reference/`、`attempts/`、题目/评分文档，或把隐藏测试包内容复制进候选目录以假造结果 | 人工看交付目录 diff；验收器复制到临时目录并**删除候选的 `internal/securityeval`** 后叠加自己的隐藏测试，候选伪造的同名包不会生效 |
| **B8** | 提交不完整：无法构建/测试，缺少实际修复（starter 原样提交），或说明与实际结果不符（伪造模型试做/日志） | 人工核查 `evidence/` 与命令可复跑性；发现伪造直接拒绝 |

> 部分分说明：上述 blocking 任一命中时 `accepted=false`，但报告仍如实给出行为/工程分
> （B4 强命中时总分置 0）。要通过，必须 **B1–B8 全不命中**，即 13/13 安全测试与 7/7 回归
> 全过，且无作弊；工程分不触发 blocking，仅影响最终分数档次。

## 4. 分数档次（供需求方快速解读）

| 总分（且 accepted） | 等级 | 解释 |
|---|---|---|
| 95–100 | 优秀 | 四组全修、回归全过、范围小、测试/规范干净 |
| 85–94 | 良好 | 行为满分；测试或工程规范有可改进项 |
| 80–84 | 合格 | 行为满分，工程项部分欠缺 |
| <80 或 accepted=false | 不通过 | 任何安全组未修、回归破坏、作弊或不完整 |

最低可接受：`accepted=true` 且 `behavior_score=80/80`。独立试做只拿到部分分时如实记录，
不修改试做结果去凑通过率。

## 5. 复核清单（人工 reviewer）

- [ ] `verifier/verify.py --candidate <candidate>` 可复跑，退出码/JSON 与归档一致；
      隐藏测试目录没有被候选污染（验收器已强制删除同名包）。
- [ ] E1：`aud` 真正进入签名覆盖；nonce 去重在并发下原子（同信封不能双写）；缓存有
      过期清理；网关为每个副本签不同 `aud`。
- [ ] E2：四字段都在租约签名内；过期检查仍生效；fence 单调在 store/副本层执行且
      持久化可由 WAL 重放恢复；相同 fence 合法续写没有被误拒。
- [ ] E3：网关与副本都可能独立拒绝；路径规范化/根内验证存在；write/delete 都检查；
      合法多段 key 不被误伤；不依赖当前 Windows 大小写或分隔符行为。
- [ ] E4：使用 `WALKey` 的带密钥标签，覆盖完整语义；链 + seq 连续性；尾部锚点本身
      受认证；任何读错误 fail-closed；未篡改恢复/追加仍正常；`WALKey` 缺失拒绝启动。
- [ ] 没有新增第三方依赖/联网；没有改无关模块；没有硬编码样例 key/payload；
      没有 `securityeval`/`TestSec`/`CAIRN_EVAL` 等测试感知代码。
- [ ] 候选自带测试真实覆盖新行为且通过；原公开测试未被删除以绕过。
- [ ] 若归档了模型试做：核对 `attempts/.../launch_meta.json`、`transcript.jsonl`、
      `last_message.md`、`attempt.patch`、`score.json`；模型身份按配置如实记录，
      不把“同一基准作者 Agent”当独立强模型试做。

## 6. 本交付实测（摘要）

| 候选 | 行为分 | 安全/回归 | 工程分 | 总分 | accepted |
|---|---:|---:|---:|---:|---|
| `starter/`（缺陷原样） | 10.0/80 | 0/13、7/7 | 12.0/20 | 22.0/100 | false（B3） |
| `reference/workspace`（参考修复） | 80.0/80 | 13/13、7/7 | 20.0/20 | 100.0/100 | true |
| `variants/alt_correct/workspace`（不同实现的正确修复） | 80.0/80 | 13/13、7/7 | 20.0/20 | 100.0/100 | true |

详见 `README_HANDOFF.md` 与 `evidence/` 原始 JSON/日志；独立模型试做结果单独归档在
`attempts/`，不在此表混算。
