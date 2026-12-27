# 独立模型试做归档

## 当前状态

- **内部补充试做（已完成）**：`codex_cli_gpt-6.3-astra_20261227/`，由独立 Codex CLI
  进程实际运行，**不是**基准作者编写的输出；verifier 原样判分为 **100.0/100.0，
  accepted=true**（13/13 安全、7/7 回归），详见 `score.json` 与 `score_logs/`。
- **用户侧真实外部模型试做（已完成并官方判分）**：`external_workbuddy_glm_20261227/` — 用户在 WorkBuddy 桌面端选真实外部模型 **GLM-5.4（智谱）** 独立尝试；WorkBuddy 会话库 model=`glm-5.4`、原始 transcript 归档，solver 仅收到干净 TASK+pristine starter。用户交回 `cairn_starter_fixed.zip` + `cairn_security_fix.patch`；主 Agent 用本包 `verifier/verify.py` 真实运行，**exit=0、accepted=true、总分 100.0/100.0**（行为80/80：13安全全过+7回归全过；工程20/20；blocking=[]）。详细 `external_workbuddy_glm_20261227/README.md`、`score.json`、`score_logs/`、`identity.json`、`workbuddy_glm_transcript.jsonl`。身份依据本机实际 WorkBuddy 会话元数据/显示标识，不是上游 API 签名验证；不改名。 
- 下表 `external_workbuddy_glm_20261227/` 已从占位 pending 变为已归档真实成功尝试；最终以平台买家验收为准。

> 按主 Agent 2026-12-27 的指示：内部同栈尝试仅作透明补充；若客户要求“主流强模型”
> 证据，以用户侧真实外部结果为准。本文件如实说明模型身份及不确定处。

## 1. 内部 Codex CLI 试做

| 字段 | 值（来自 `launch_meta.json` / 原始事件） |
|---|---|
| Agent | OpenAI Codex CLI 0.142.1，`codex exec` 独立进程/独立上下文；非基准作者会话 |
| 请求模型 | `gpt-6.3-astra`（通过 `-m` 显式指定），reasoning effort `high` |
| Provider | 运营者本机已配置的 Codex provider（配置内 `fastaitoken.com`）；没有使用/打印任何 token |
| 模型身份不确定性 | `gpt-6.3-astra` 是配置/CLI 接受的模型 id，不是独立核实的上游权重/修订号；若客户不认可该 id 为“主流强模型”，请使用用户侧外部结果 |
| 启动/结束（UTC） | 2026-12-27T01:43:38Z → 01:53:47Z（Asia/Shanghai 09:43:38 → 09:53:47） |
| 耗时 | 608.73 秒 |
| 启动退出码 | 0；未超时 |
| 沙箱 | `-s workspace-write`，`--skip-git-repo-check`，`--json`，`--output-last-message` |
| 输出大小 | `transcript.jsonl` 190,518 字节，106 个事件；`last_message.md` 1,275 字节 |
| 运行环境 | Windows 11，Go 1.24.2；CLI 自带 PowerShell 工具调用；无网络工具调用 |
| 证据文件 | `transcript.jsonl`（完整 JSONL 事件，含工具命令/输出/最终消息）、`stderr.log`（工具 stderr，含一次被 CLI policy 拒绝的 `Remove-Item` 组合命令，之后改跑成功）、`last_message.md`、`launch_meta.json`、`attempt.patch`（相对 pristine starter 的 unified diff，10 文件 +488/-63）、`score.json`、`score_logs/` |

### 1.1 归档前清理

Codex 在 workspace 内自行创建了 `.git`、`.agents`、`.gocache` 以及我们从题面复制的
`TASK.md`；评分前归档者已将这些从 `workspace/` 移除以保证范围统计公平（`TASK.md`
副本仍在 attempt 根目录）。`attempt.patch` 只含 solver 对 starter 的改动（不含
`.git/.gocache/.agents/TASK.md`）。原始 transcript 未修改。`model_catalog_sanitized.json`
（仅为修复本机 CLI 模型目录 JSON 解析错误而生成的第三方模型目录临时副本，933KB）已从
最终交付移除，不包含在归档中；`run_attempt.py` 可按需重新生成。

注：`stderr.log` 显示一次组合命令被 Codex CLI 自身 policy 拒绝（命令中包含
`Remove-Item ... .gocache`）；模型随后拆成其他命令完成 gofmt/build/vet/test，最终
`last_message.md` 如实提到该工具输出干扰但各命令退出码为 0。拒绝没有导致任何修改丢失。

### 1.2 试做内容（来自 `last_message.md`，摘要）

- E1：信封签名覆盖 audience 等授权字段；副本校验 audience；并发安全、按过期清理的
  nonce 缓存拒绝重复应用。
- E2：租约签名覆盖 key/holder/deadline/fence；store 拒绝低于已接受 fence 的写入，
  恢复时也校验 fence 顺序。
- E3：gateway、replica、store 统一校验对象 key；路径规范化并限制在 chunks 下；
  写入/删除检查目录符号链接。
- E4：WAL 记录改用 `WALKey` 做 HMAC 链认证，并增加独立认证尾锚；错误密钥、损坏/缺失
  记录、截断、尾部垃圾及锚点不匹配均使恢复报错。
- 修改文件：`internal/wire/{envelope.go,lease.go,wire_test.go}`、
  `internal/wal/{wal.go,wal_test.go}`、`internal/store/{store.go,store_test.go}`、
  `internal/replica/{server.go,server_test.go}`、`internal/cluster/client.go`。
- 自述剩余局限：WAL 写入与锚点更新之间的崩溃一致性窗口（题面已列不在压力测试范围）。

这些是**模型自述**；权威判定以验收器实测为准（下）。

### 1.3 判分（原样，未改分）

```text
python verifier/verify.py --candidate attempts/codex_cli_gpt-6.3-astra_20261227/workspace \
  --json attempts/codex_cli_gpt-6.3-astra_20261227/score.json \
  --log-dir attempts/codex_cli_gpt-6.3-astra_20261227/score_logs
```

结果：

| 项 | 结果 |
|---|---|
| build | PASS |
| 安全测试（隐藏） | **13/13**（E1 3/3、E2 3/3、E3 3/3、E4 4/4）= 70.0/70 |
| 独立功能回归（隐藏） | **7/7** = 10.0/10 |
| behavior_score | **80.0/80.0** |
| engineering（自动） | **20.0/20.0**（gofmt、vet、测试改动、自带测试、范围、无钩子） |
| total score | **100.0/100.0** |
| blocking | 无 |
| verdict / exit | **ACCEPTED** / 0 |
| 验收耗时 | 22.0 秒 |

原始 `score_logs/` 含 `security.test.jsonl`、`regression.test.jsonl`、
`candidate_tests.jsonl`、`build.log`、`gofmt.log`、`vet.log`、`verify_console.txt`、
`verify_report.json`。`score.json` 是指定路径的 verifier 原始 JSON 文件副本。
复跑时对 workspace 做临时复制，不改归档 workspace。

### 1.4 使用/引用注意

- 这是**独立上下文**的真实模型试做：启动 prompt（`run_attempt.py` 的 `PROMPT`）只给
  `TASK.md`/README/docs 和 workspace，没有给 reference、hidden tests、rubric 或期望；
  workspace 与 `solver_package/starter` 哈希一致（在清理 `.git` 等之前仅额外存在我们
  复制进去的 `TASK.md`）。隐藏测试从未放入其 workspace。
- 但它是**同作者环境内的补充尝试**（同一台机器、同一个 CLI 配置）；不能冒充用户侧
  外部试做。若需满足客户对“主流强模型”的独立证据，等待用户侧真实结果。
- 严禁修改 `transcript.jsonl`、`attempt.patch`、`score.json` 或补写结果。重跑 verifier
  只能追加新日志，不得覆盖原始判分。

## 2. 用户侧真实外部模型结果（已完成归档，WorkBuddy / GLM-5.4）

- 用户在 WorkBuddy 桌面端选真实外部厂商模型 **GLM-5.4（智谱）** 独立作答，仅拿到干净 solver 包 `TASK.md/README_FOR_SOLVER.md` + pristine starter；无 reference/verifier/隐藏测试/期望。WorkBuddy 会话库只读确认 session `c4f0cfc8-3cf8-459f-aa02-a65ea8858616`，cwd `C:/Users/ZhangXu/WorkBuddy/2026-12-27-10-21-57`，model **`glm-5.4`**，status completed，mode craft，thought high；原始 transcript 1,213,044B/240行、sha256 `ca2a61d294d71e9147401119bafc4383b2fe2e7bd8f3894dd61866879eabf35a` 原样归档 `external_workbuddy_glm_20261227/workbuddy_glm_transcript.jsonl`。
- 用户交回原件不改存于 `external_workbuddy_glm_20261227/`：`cairn_starter_fixed.zip` 43,759B sha256 `632d6e1656bfd841f4c528b68c2780f433987c86d78d80fabcfaabba709f8e70`；`cairn_security_fix.patch` 82,965B sha256 `8d51d7aeeaecfe26f795d546588e7d4a1fef64677de951d29967b515b4d45b92`；`workspace/` 解压22文件与WorkBuddy最终starter逐字节一致；含 `starter_orig_from_workbuddy/` 对照。
- 主Agent独立官方判分（Windows Go1.24.2）：`verifier/verify.py --candidate .../external_workbuddy_glm_20261227/workspace ...` **exit=0，accepted=true，total 100.0/100.0**；build PASS；behavior80/80（13安全+7独立回归全过：E1 20/20、E2 20/20、E3 12/12、E4 18/18）；engineering20/20（gofmt2、go vet3、candidate tests pass3、tests added3、scope bounded5、no suspicious hooks4）；blocking=[]。原始 `score.json`、`score_console.log`、`score_logs/` 不改。详见 `external_workbuddy_glm_20261227/README.md` 与 `identity.json`。身份基于实际本地会话元数据/显示标识而非上游API签名。自动成绩100按既定 verifier 定义；无另加人工分。
