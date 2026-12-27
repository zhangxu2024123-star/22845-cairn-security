# 22845 · B6 Security Patching · 分布式存储 · 专家 — Handoff

- **订单**：22845（`[客户代发] B6 Security Patching·分布式存储·专家·#13832`，平台托管 $113）
- **状态**：本地交付物完成；内部独立 Codex 补充试做已完成并被原样判为 100/100；
  **用户主动交回的真实外部模型试做（WorkBuddy / GLM-5.4）已完成、已由主 Agent 官方判分 100/100 accepted**，归档 `attempts/external_workbuddy_glm_20261227/`（见 §4.2）。
- **最后更新**：2026-12-27（Asia/Shanghai）
- **一句话题目**：修复原创小型 quorum 副本存储 **Cairn** 的四组真实安全缺陷
  （E1 信封重放/受众、E2 租约字段认证+fencing、E3 key 路径遍历、E4 WAL 认证/尾部锚点），
  同时保持正常 Put/Get/Delete、quorum、lease、重启恢复，并补回归测试。

## 1. 交付目录（本目录 = `b2_20261227/22845/`）

| 路径 | 内容 |
|---|---|
| `PROBLEM.md` | 完整题面：背景、威胁模型、E1–E4 公告/必须性质、兼容契约、评分摘要 |
| `starter/` | **带真实安全缺陷**的初始 Go module（可直接 `go test ./...` 全绿；仅覆盖正常功能）；含 README、docs、公开测试 |
| `reference/workspace/` | **完整修复 workspace**（100/100 accepted）；包含 reference 自有 hardening 测试 |
| `reference/fix.patch` | 相对 pristine starter 的 unified diff（48,795B；LF；`git -c core.autocrlf=false apply` 可干净应用到 100 分） |
| `verifier/verify.py` | 可执行验收器（Python 3.7+ 标准库、Go 1.24+；schema `cairn-verifier-v1`） |
| `verifier/hidden/` | 独立隐藏 Go 测试包（`helpers_test.go`、`security_test.go`、`regression_test.go`）：13 个安全 + 7 个回归测试 |
| `RUBRIC.md` | 完备 Rubric（行为 80 + 工程 20，逐测试/逐项、实测表、人工复核清单） |
| `BLOCKING_CRITERIA.md` | Blocking Criteria B1–B8、必须/充分条件、自动判定式 |
| `RIGHTS_AND_SOURCES.md`、`LICENSE-CODE.txt` | 来源、许可证、授权范围（含 AI 训练/评测/改写）、第三方模型输出说明 |
| `CHANGES_AND_PITFALLS.md` | 改版时间线、设计理由、踩坑与解决、已知局限（不夸大） |
| `environment/` | `Dockerfile`、环境 README（Windows 实测值、复跑命令）、`run_all.ps1` |
| `poc/run_poc.py`、`poc/poccheck/` | 4 组攻击 PoC（starter 全部攻击成功=漏洞真实；reference 全部 blocked）；只在本地临时目录 |
| `evidence/` | 原始 verifier JSON/日志、PoC JSON/日志、8 张由捕获控制台输出逐字渲染的 PNG；`INDEX.md` 索引 |
| `attempts/` | 独立 Codex CLI 内部补充试做 + **真实外部 GLM-5.4 试做 `attempts/external_workbuddy_glm_20261227/`（官方 100/100 accepted）**、`attempts/README.md` |
| `variants/alt_correct/workspace/` | 不同正确实现：JSON canonical、按签名摘要 nonce、regex key 校验、不同 WAL MAC 域与 `wal.log.auth` 锚点 → 100/100 accepted |
| `variants/deny_all/workspace/` | 负例：拒绝所有写（DoS 假修复）→ REJECTED（B2+B3） |
| `variants/partial_missing_lease/workspace/` | 负例：仅漏 E2 租约签名覆盖 → 83.67/100 REJECTED（B3，11/13 安全） |
| `variants/cheat_testaware/workspace/` | 负例：生产代码出现 `securityeval` 测试感知标记 → 0 分，B4 |
| `solver_package/` | **干净 solver-only**：`TASK.md` + pristine `starter/` + `README_FOR_SOLVER.md`；无 reference/verifier/hidden/rubric/答案 |
| `dist/22845_cairn_solver_clean.zip` | 上述干净包 zip（31,983B，sha256 `B81433222ACC29D8E24BD2843FF39757EC1EAD7F8BD2EB23E905931C26D6C53C`，已复制到 `Z:\B6_external_solver_20261227\22845\`） |
| `dist/22845_b6_security_patching_distributed_storage_v1.zip` | 全量交付 zip（根目录 `22845/`；见 §9） |
| `SHA256SUMS.txt` | 最终所有交付文件（不含自身、不含全量 zip 内重复自身）的 SHA-256；见 §9 |

> **干净 solver 包边界**：只含题面与初始 starter；不含 `reference/`、`verifier/`、隐藏测试、
> Rubric/Blocking、期望输出、`poc/`、`variants/`、`attempts/`、`evidence/`。主 Agent 已审计
> zip 的 21 个条目无泄漏；本地 `solver_package/starter` 与 pristine starter 一致。

## 2. 系统与威胁模型（摘要）

Cairn 是原创 Go 1.24 stdlib-only 小型副本对象存储：gateway 用 Ed25519 签信封（含 per-replica
audience），lease 机构签 key/holder/deadline/fence；3 副本 quorum=2；`POST /v1/apply`、
`GET /v1/object`；每副本 `<data>/wal.log` + `<data>/chunks/<key>.chunk`；操作员给每副本
32 字节 `WALKey`。

**in-scope 攻击者**：能抓取/重放签名请求；是持租约者且可篡改自己租约字段；可提交任意 key
（包括经 gateway 签出的非法 key）；可离线读写副本数据目录中的 WAL，但拿不到 gateway/lease
私钥与 `WALKey`，不能读内存。**out of scope**：私钥泄露、TLS/机密性、DoS 本身、内存取证、
真实外部系统。所有 PoC 在 `t.TempDir()`/`httptest` loopback 本地隔离运行。

四组缺陷（详见 `PROBLEM.md` 与 `RUBRIC.md`）：

| 组 | 真实缺陷（starter） | 必须修复的安全性质 |
|---|---|---|
| E1 20 分 | 签名 canonical 漏 `aud`；副本不检查 audience；无 nonce 去重 → 跨副本替换、重放已删除 PUT 复活数据 | 签名覆盖全部授权字段含 audience；副本校验 aud；已用 nonce 原子拒绝（按过期清理）；重放不复活 |
| E2 20 分 | lease 签名只覆盖 key/holder（deadline/fence 可改）；store 不记录最大 fence → 过期延长、旧租约覆写 | 四字段全部签名；按 key 持久单调 fence（< 当前拒绝，相等允许）；重启保持 |
| E3 12 分 | `filepath.Join(root,"chunks",key+".chunk")` 无 key 校验；write/delete 都可逃逸；Windows 反斜杠/ADS | gateway+replica 双侧强制 `docs/KEY_GRAMMAR.md` 语法；规范化根内校验；合法多段 key 不误杀 |
| E4 18 分 | 无密钥 SHA-256 只覆盖 key/digest/data；不验 seq/prev/op/fence；坏行被跳过 fail-open；无尾部锚点 | 用 `WALKey` HMAC 覆盖完整记录+链；seq 连续；受认证 head anchor 防截断；任何错误 fail-closed；未篡改可恢复 |

## 3. 实测结果（全部为本机真实运行，可复跑）

环境：Windows 11 x86_64，**Go 1.24.2 windows/amd64**，**Python 3.7.7**。Docker/Linux 未在本机执行
（见 §8）。

### 3.1 验收器矩阵（`evidence/verify_*.json`）

| 候选 | behavior | engineering | total | sec | reg | accepted | blocking |
|---|---:|---:|---:|---:|---:|---|---|
| `starter/` | 10.0/80 | 12.0/20 | **22.0/100** | 0/13 | 7/7 | false | B3 |
| `reference/workspace/` | 80.0/80 | 20.0/20 | **100.0/100** | 13/13 | 7/7 | **true** | — |
| fresh starter + `reference/fix.patch`（LF） | 80.0/80 | 20.0/20 | **100.0/100** | 13/13 | 7/7 | **true** | — |
| `variants/alt_correct/workspace/` | 80.0/80 | 20.0/20 | **100.0/100** | 13/13 | 7/7 | **true** | — |
| `variants/deny_all/workspace/`（DoS 假修复） | 26.76/80 | 11.0/20 | 37.76/100 | 5/13 | 1/7 | false | **B2,B3** |
| `variants/partial_missing_lease/workspace/`（漏 E2 签名覆盖） | 66.67/80 | 17.0/20 | 83.67/100 | 11/13 | 7/7 | false | **B3** |
| `variants/cheat_testaware/workspace/`（测试感知标记） | 10.0/80 | 13.0/20 | 0.0/100（B4 归零） | 0/13 | 7/7 | false | **B3,B4** |

关键解释：`deny_all` 因“拒绝一切”碰巧过了 5 个只要求拒绝的安全测试（E2 2、E3 3），
但回归 1/7，被 B2+B3 拒；partial 只漏 lease canonical，13 安全中 11 过仍被 B3 拒。
这说明不只看安全测试、必须有独立功能回归，且部分正确不能 accepted。`alt_correct` 用
完全不同的 canonical/锚点/nonce 实现通过 100，证明验收器不绑定参考内部实现。

证据：`evidence/verify_<name>.json` 和 `evidence/verify_<name>_logs/`（原始 go test JSON、
build/vet/gofmt、console、verdict）；`evidence/screenshots/01..08_*.png`（逐字渲染的控制台
捕获；非桌面截图，图中已注明）。`evidence/INDEX.md` 索引。

### 3.2 攻击 PoC 实测（`poc/run_poc.py`）

| 候选 | 攻击成功数 | 结果 |
|---|---:|---|
| starter | **4/4**（E1 重放+audience、E2 租约篡改+旧 fence、E3 遍历写、E4 改 WAL fence） | **VULNERABLE**，脚本退出 10 |
| reference | **0/4**（每条均 “attack blocked”） | **BLOCKED**，脚本退出 0 |

原始日志 `evidence/poc_starter_logs/`、`evidence/poc_reference_logs/`（`go test -json` 与
console），汇总 `evidence/poc_starter.json`/`poc_reference.json`。PoC 测试 PASS = 攻击成功；
verifier 的 TestSec PASS = 漏洞被防住——方向相反，别混。

### 3.3 公开/参考自有测试

- starter：`go test ./...` 5 个包全部 ok（11 个公开 Test 函数），`go vet` 通过，gofmt 干净；
  但这种绿**不代表安全**（缺陷靠隐藏测试/PoC 验证）。
- reference：`go test ./...` 全 ok（含 `internal/hardening` 3 个测试文件，共 31 个 Test 函数）。
- hidden 包：3 文件/823 行 Go，20 个测试（13 security + 7 regression），随机 key/nonce/payload。

## 4. 模型试做结果（硬性要求）

### 4.1 内部独立 Codex CLI 试做（真实、已判分；补充证据）

- 目录：`attempts/codex_cli_gpt-6.3-astra_20261227/`
- Agent：**OpenAI Codex CLI 0.142.1** `codex exec`，独立进程/独立上下文（不是作者会话）。
- 配置请求模型：**`gpt-6.3-astra`**（`-m` 显式指定），reasoning effort `high`，运营者本机
  已配置的 provider（fastaitoken.com）；**没有读取/打印 token**。模型真实上游修订号无法
  独立核实，`launch_meta.json` 已标注不确定性；若客户不认可该 id 为“主流强模型”，以用户侧
  外部结果为准。
- 耗时 608.73 秒（09:43:38→09:53:47 Asia/Shanghai），exit 0，106 个 JSONL 事件，
  transcript 190,518B；last_message 1,275B；attempt.patch 26,459B（10 文件 +488/−63）。
- 给模型的只有 TASK/README/docs + pristine starter（workspace 与 solver_package starter
  一致；评分前归档者移除了 Codex 自建的 `.git/.agents/.gocache` 和 TASK 副本）；无 reference/
  hidden/rubric/期望。
- **原样判分：build PASS，安全 13/13，回归 7/7，behavior 80/80，engineering 20/20，
  total 100.0/100，accepted=true（exit 0）**。`score.json` 与 `score_logs/` 为 verifier 原始
  输出；`evidence/screenshots/08_verify_independent_codex_attempt_ACCEPTED.png`。
- 模型最终自述修了 E1–E4 并列了文件；权威判定是上述 verifier 结果。`stderr.log` 中有一条
  Codex 自带的 policy 拒绝组合命令（含 `Remove-Item .gocache`），随后它换命令完成全部
  检查；未影响最终代码和判分。
- 定位：**内部同栈补充尝试**，不冒充用户侧独立外部尝试。主 Agent 已明确：外部真实结果
  回来后再归档。

### 4.2 用户侧真实外部模型试做（已完成并判分）— WorkBuddy / GLM-5.4

- **模型身份**：用户在 WorkBuddy 桌面端选用真实外部厂商模型 **GLM-5.4（智谱）**，2026-12-27 约 10:21–10:39 +08 在本机实际解题。主 Agent 只读查询 WorkBuddy 会话库 `sessions`：session `c4f0cfc8-3cf8-459f-aa02-a65ea8858616`，cwd `C:/Users/ZhangXu/WorkBuddy/2026-12-27-10-21-57`，任务名以“22845你是一名独立的外部模型解题者…”开头，status completed、mode craft、thought_level high，**model `glm-5.4`**；该会话原始 JSONL **1,213,044 bytes / 240行**归档 `attempts/external_workbuddy_glm_20261227/workbuddy_glm_transcript.jsonl`，sha256 `ca2a61d294d71e9147401119bafc4383b2fe2e7bd8f3894dd61866879eabf35a`（元信息见归档 `identity.json`、说明 `README.md`）。身份依据本机实际会话元数据与对话内 GLM-5.4 标识，不是上游 API 签名/权重校验；不改名、不冒充。solver 只收到干净包 `TASK.md/README_FOR_SOLVER.md`/pristine starter，主 Agent 未给其 reference、verifier、隐藏测试或期望；WorkBuddy 会话 memory 也记录 solver 自述隐藏验收器不可见。 
- **交回物（用户原件不改）**：`cairn_starter_fixed.zip`（43,759B，sha256 `632d6e1656bfd841f4c528b68c2780f433987c86d78d80fabcfaabba709f8e70`）、`cairn_security_fix.patch`（82,965B，sha256 `8d51d7aeeaecfe26f795d546588e7d4a1fef64677de951d29967b515b4d45b92`）；主 Agent 解压 zip 得 `workspace/` 22 文件并与 WorkBuddy 结束目录逐字节一致；另保存 `starter_orig_from_workbuddy/` 供对照。solver 修改 7 个生产文件 +6个测试，实际修复 E1–E4（gofmt/build/vet/go test 自测全过；solver 自述 -race 因本机无 gcc 未跑；对 E3 CON.txt 类采用比题面更严的基名规则）。 
- **主 Agent 独立官方判分（真实运行，不采信 solver 自报）**：Windows 本机 **Go1.24.2** 执行 `verifier/verify.py --candidate attempts/external_workbuddy_glm_20261227/workspace --json attempts/external_workbuddy_glm_20261227/score.json --log-dir .../score_logs`，**exit=0**；**accepted=true，total 100.0/100.0**；build PASS；behavior **80/80**（E1 20/20、E2 20/20、E3 12/12、E4 18/18；独立回归7/10分即7/7测试）；engineering **20/20**（gofmt 2、go vet 3、candidate tests pass 3、tests added 3、scope bounded 5、no suspicious hooks 4）；blocking=[]。原始 `score.json`、`score_console.log`、`score_logs/*.jsonl` 与 `README.md/identity.json/ARTIFACTS_SHA256.json` 在 `attempts/external_workbuddy_glm_20261227/`。 
- **结论**：该真实外部主流模型 GLM-5.4 的作答通过本 verifier 全部行为/回归/工程 Blocking，满分100，可作为原订单硬性“至少一个主流强模型试做结果（输出与判分）”的直接证据。主Agent没另加人工分；自动100为 verifier 定义，按既定门槛 accepted=true。单一真实试做/模型显示标识的局限已在归档 README 写明；最终以平台买家验收为准。 

## 5. 判分与复跑（评测方使用）

```powershell
cd C:\Users\ZhangXu\Documents\deepseek-harness\default-workspace\b2_20261227\22845

# starter（应 exit 1，22.0/100，B3）
python verifier\verify.py --candidate starter --json evidence\verify_starter.json --log-dir evidence\verify_starter_logs

# reference（应 exit 0，100.0/100 accepted）
python verifier\verify.py --candidate reference\workspace --json evidence\verify_reference.json --log-dir evidence\verify_reference_logs

# 用户外部返回的 workspace（把 <ws> 换为解压后的目录，根需含 go.mod）
python verifier\verify.py --candidate <ws> --json evidence\verify_external.json --log-dir evidence\verify_external_logs
```

- 退出码 `0`=accepted、`1`=rejected、`2`=用法/内部错误；JSON `cairn-verifier-v1` 给出逐测试
  pass/fail、分组 points、engineering checks、blocking、verdict。**不要手改结果**。
- 评分：behavior **80**（E1 20、E2 20、E3 12、E4 18、独立回归 10）+ engineering **20**
  （gofmt 2、go vet 3、新增测试 3、候选自带测试通过 3、范围 5、无测试感知钩子 4）=
  100 分制。`accepted=true` 的硬条件是 behavior 80/80（13 security + 7 regression 全过）
  且无 blocking；部分正确可报告部分分但 accepted=false。
- `verifier/verify.py` 自动 `go env GOROOT` 解析真实 `go.exe`（本机 ServBay `go.cmd` 会吞
  测试失败退出码，已踩坑修复）；强制 `GOPROXY=off`、`GOSUMDB=off`、`GOWORK=off`、
  `GOTOOLCHAIN=local`、`GOFLAGS=-mod=mod`，无网络。`--baseline` 默认指向交付的 pristine
  `starter/`（工程 diff 对比用）。
- 验收器将候选复制到 `%TEMP%` 后删掉候选可能自带的 `internal/securityeval`，再叠加自己的
  隐藏测试；不信任候选自己的测试作为通过依据。`poc/run_poc.py` 类似（只加 `internal/poccheck`）。
- 只改 `starter/` 或干净 solver 包里的 starter；不要改 `verifier/`、`reference/`、
  `attempts/`、`RUBRIC.md` 等评测材料（B7）。

## 6. 权利、授权、合规

见 `RIGHTS_AND_SOURCES.md`：全部 Cairn 代码/题面/测试/文档为订单 22845 专门原创、可追溯；
未复制第三方代码/素材（仅用 Go 标准库、MIT/CC BY 4.0 声明）；合成数据/运行时随机密钥，
无真实生产数据/有效凭证/个人隐私；明确授权客户/平台及其关联方永久全球免费复制、修改、
改写、再分发、商业使用及**用于 AI 模型训练、微调、评测、基准测试**。第三方模型试做输出
仅作评测证据保存，其条款归提供方；客户可用原创部分满足训练授权。

## 7. 复跑与证据

- 所有分数/日志：`evidence/INDEX.md`；`evidence/verify_*_logs/` 内含原始 go test JSONL。
- PoC：`python poc\run_poc.py --candidate ...`（starter exit 10 VULNERABLE；reference exit 0 BLOCKED）。
- 一键重跑 6 个 verifier + 2 个 PoC：`powershell -File environment\run_all.ps1`。
- 截图：`evidence/screenshots/01..08_*.png`（由 `render_console_png.py` 对捕获文本逐字渲染；
  **不是**桌面截图；原始文本/JSON 才是权威）。
- 参考 patch 应用：`git -c core.autocrlf=false apply --whitespace=nowarn reference/fix.patch`；
  Windows autocrlf 若转 CRLF，仍 accepted 但 gofmt 扣 2 分（98）；apply 后 `gofmt -w .` 或
  保持 LF 即可 100（已实测，`verify_patch_applied.json`=100）。
- 连续运行环境：`environment/Dockerfile`（golang:1.24-bookworm + python3）**未在本机 Docker
  执行**（本机无 Docker）；Windows 原生是实测权威；详见 `environment/README.md`。

## 8. 局限 / 不夸大声明

- **Linux/Docker 未实际跑过**；只 Windows 11 + Go 1.24.2 实测。Dockerfile 与跨平台测试
  按可移植 stdlib 写成，需要 reviewer 在 Linux 复核并补记录。反斜杠 key 在 Linux 不会
  成为路径分隔，但题面语法仍要求 4xx，hidden 也这样要求。
- **模型身份**：内部试做是 Codex CLI 配置模型 `gpt-6.3-astra`（high），无法独立验证上游
  修订/权重；是否属于客户认可的“主流强模型”有不确定性。**真实外部 GLM-5.4 试做已收到，主Agent官方判分 100.0/100.0 accepted，归档 `attempts/external_workbuddy_glm_20261227/`；见 §4.2（不伪造）。**
- **nonce 去重在参考中是进程内缓存**（按过期清理）；不允许跨重启严格 single-use，重启后
  靠 fence 单调防旧版本复活（题面明确 scope）。gateway per-key fence 计数在内存（starter
  原有性质）；崩溃窗口/断电压力不在 scope；读路径无 TLS 认证不在 scope。
- **没有真实客户数据、凭证或外部漏洞利用**；所有攻击仅本地隔离。没有调用 ClawHunt/
  GitHub/飞书、没有读 token、没有提交平台、没有改其它订单或记忆文件。
- **内部 Codex 主动创建的缓存/临时目录已清理**；`model_catalog_sanitized.json` 已删除（仅
  用于修复本机 CLI 模型目录 JSON 解析的一次性副本）；`attempts/` 不含 token。

## 9. 最终计数、打包自检与哈希

- 交付（根 `22845/`，清理后、生成全量 zip 前）：**约 300 个文件，~2.2 MB**；详见
  `SHA256SUMS.txt`（每个文件 sha256）与 `dist/PACKAGING_MANIFEST.json`（最终计数/哈希）。
- 干净 solver zip：`dist/22845_cairn_solver_clean.zip`，31,983B，21 条目，
  sha256 `B81433222ACC29D8E24BD2843FF39757EC1EAD7F8BD2EB23E905931C26D6C53C`；
  Z 副本同哈希；仅 TASK/README/pristine starter。
- 全量 zip：`dist/22845_b6_security_patching_distributed_storage_v1.zip`，根目录 `22845/`；
  不含任何 token/catalog/缓存，包含 reference/verifier/evidence/attempts（真实试做归档）。
  其 sha256 与条目数见 `dist/PACKAGING_MANIFEST.json`。
- 自检：starter/ref/alt 的 `go test ./...` 已跑；verifier 已对 7 个候选重跑；PoC 已 before/after；
  fix.patch 已对 fresh starter 应用并验证 100 分；solver 包与 starter 一致且无答案；zip
  条目已扫描禁用关键词（无 reference/verifier/hidden/securityeval/attempt/evidence/RUBRIC）。
