# 改版记录与踩坑记录（22845）

## 1. 改版时间线（2026-12-27，Asia/Shanghai）

| 版本 | 内容 |
|---|---|
| v0.1 | 确定题目：原创 Go 1.24 小型 quorum 副本存储 **Cairn**；设计 4 组真实缺陷 E1–E4（信封重放/受众、租约字段认证+fencing、key 路径遍历、WAL 元数据/尾部认证）。写 starter（wire/wal/store/replica/cluster/cairnd）与公开测试 |
| v0.2 | 公开测试在 starter 全绿；写独立隐藏测试 `verifier/hidden`（13 security + 7 regression），确认：starter 安全 0/13、回归 7/7；reference 安全 13/13、回归 7/7 |
| v0.3 | 完成 reference 修复（`wire.ValidKey`、canonical 覆盖全部语义字段、nonce 缓存、fence 单调、HMAC WAL + 链 + 受认证 head anchor、WALKey 强制）；加 reference 自带 hardening 测试；写 `poc/poccheck`（4 组攻击，starter PASS=漏洞成功，reference FAIL=被阻断）与 `verifier/verify.py` |
| v0.4 | 修复 verifier 在本机 ServBay `go.cmd` 包装下**测试失败但 exit code 被吞为 0** 的问题：用 `go env GOROOT` 解析真实 `go.exe`；重新跑全部 6 个候选并覆盖 evidence。该问题影响 `partial_missing_lease` 的工程分（17 而非 20），不影响 blocking |
| v0.5 | 增加 `variants/alt_correct`（不同签名 canonical、不同 nonce 键、正则 key 校验、不同 WAL MAC/锚点文件名与格式）→ 100/100 accepted；增加负例 `deny_all`（37.8/100 REJECTED，B2+B3）、`partial_missing_lease`（83.7/100 REJECTED，B3）、`cheat_testaware`（0 分，B4） |
| v0.6 | 写 `PROBLEM.md`、`RUBRIC.md`、`BLOCKING_CRITERIA.md`、`RIGHTS_AND_SOURCES.md`、`environment/*`；制作干净 solver-only 包 `solver_package/` + zip 并复制到 `Z:\B6_external_solver_20261227\22845`（仅 TASK + pristine starter + README；sha256 B81433…）。主 Agent 已审计 21 个 zip 条目无泄漏 |
| v1.0 | 归档内部独立 Codex 试做（真实 transcript/补丁/分数）；写 HANDOFF、SHA256SUMS、打包自检；等待用户侧外部模型结果后由主 Agent 归档 |

## 2. 为什么这样设计

- **真实分布式语义**：不是单文件 toy。gateway 对每个副本签发 audience 不同的 Ed25519 信封；
  lease 机构独立签名；副本 quorum=2、单副本宕机容错、读按最高有 quorum 支持的 fence；
  WAL + chunk 重建；重启恢复。漏洞横跨协议/授权/文件系统/持久化四层。
- **修复需要跨文件协同**：E1 只改 `VerifyEnvelope` 不够（还要 `SigningBytes` 覆盖 aud、
  副本检查 aud、nonce 原子去重、gateway 按副本签）；E2 同时需要签名 canonical 与 store
  单调 fence 持久化；E3 需 gateway+replica 双侧、write+delete；E4 需从无密钥 SHA 换成
  keyed MAC、链、seq 连续与受认证尾部锚点（仅逐条 MAC 不能防尾部截断）。
- **可执行判定**：13 个隐藏安全测试全部对应公告条款；7 个回归既防删功能/DoS，也防
  过渡收紧（合法 key、随机 payload、正常 quorum、重启恢复）。
- **实现多样性**：hidden 只用 exported API、HTTP、`wal.log` JSON 字段；不要求参考的
  canonical 字节、缓存容器、锚点文件名。`variants/alt_correct` 用另一套实现通过 100 分，
  是直接证据。

## 3. 实测踩坑（均已解决或明确记录）

1. **Go 退出码被 ServBay `go.cmd` 包装吞掉**：在 `%TEMP%` 下用 Python `subprocess` 调用
   PATH 上的 `go`（实际是 `C:\ServBay\bin\go.cmd`）时，`go test -json ./...` 明明输出
   FAIL 却返回 0（最初 `partial_missing_lease` 的 engineering 误给到 20）。直接用
   `GOROOT\bin\go.exe` 返回 1。`verify.py` 现在先 `go env GOROOT` 再调用真实 go.exe。
   `run_poc.py` 同步修复。**复核提示：不要退回批处理 shim。**
2. **Windows 打开文件锁**：WAL 测试在 `node.Close()` 前不能改/截断 `wal.log`，否则
   TempDir cleanup 报 “used by another process”。helper 顺序统一为 `srv.Close()` →
   `node.Close()` → 再离线篡改 → `replica.New`。
3. **`filepath.Join` 的绝对路径行为**：Go 的 Join 并不会像 Python 那样把后半段的 `/abs`
   替换为绝对路径；E3 的真实逃逸主要是 `../`、Windows 反斜杠和 delete。因此 hidden 同时
   测试相对遍历、反斜杠、双斜杠、`./`、冒号 ADS 和绝对 key，并要求统一 4xx；不能用
   “abs 不逃逸”作为拒绝理由。
4. **只在 gateway 校验 key 不够**：hidden 直接向副本签发合法签名但非法 key 的信封
   （模拟持网关签名能力的错误/更强攻击者）；只改 `cluster.GrantLease` 的实现会在
   `TestSecPathTraversalRejectedAtReplica` 失败。两侧都必须管。
5. **只靠 fence 单调无法解决重放**：同 fence 的重复 PUT 不改变版本；E1 的
   `TestSecEnvelopeSingleUse` 专门要求同 fence 二次提交也必须 4xx。同时 `TestSecReplayCannotResurrect`
   覆盖删除后重放。
6. **尾部锚点必须本身受认证**：如果只把 `head={seq,last_hash}` 明文写入，攻击者截断日志
   后可以把 head 改成任意旧记录的公开 hash；必须用 `WALKey` 对 head 做 HMAC（参考与
   alt_correct 都这样做，但文件名/格式不同）。
7. **“拒绝所有写”会让部分安全测试假通过**：`deny_all` 负例在 13 个安全测试中竟过了 5 个
   （E2 2 个、E3 3 个，因为测试只要求拒绝），但独立回归只有 1/7，被 B2+B3 拒绝。
   这验证了必须同时有正功能回归，不能只看安全测试。
8. **候选可能试图占名 `internal/securityeval`**：验收器 copytree 后先删除候选的该目录，
   再叠加自己的隐藏测试；候选伪造同名包/TestMain 不会生效（B7 复核）。
9. **Codex CLI 本机模型目录解析错误**：默认 config 的
   `~/.codex/cc-switch-model-catalog.json` 含一个 `input_modalities: "audio"`，当前 CLI
   0.142.1 报 `unknown variant audio`。临时把该值改为 `text` 的副本并用
   `-c model_catalog_json='...'` 覆盖后成功；**未读/未打印任何 token**。`--ignore-user-config`
   的探测会因默认 provider 无鉴权而挂起（已取消，未用于正式试做）。该临时目录副本已从
   最终交付中移除（`run_attempt.py` 可重新生成）。
10. **Python `subprocess` 启动 Codex 的首次失败**：`codex` 在 PowerShell 是 `.ps1`/`.cmd`，
    Python 直接传 `"codex"` 报 WinError 2；改用 `shutil.which("codex")` 返回 `.CMD` 后可
    运行。第一次失败没有产生任何模型输出，未计入 attempt。
11. **PowerShell `-replace '^package ...'` 不加 `(?m)` 只匹配整串开头**：复制 hidden
    测试到 reference `internal/hardening` 时只改了第一个文件，出现
    `found packages securityeval and hardening`；改 `.Replace(...)` 后正常。以后批量
    改包名用字面替换。
12. **reference 最初漏加自有测试**：第一轮 reference 是 97 分（engineering 的
    `tests_added_or_updated` 0 分），加入 `internal/hardening`（与独立隐藏测试等价的
    回归/安全测试，包名不同）后 100 分。注意 verifier 只删 `internal/securityeval`，
    不会删候选自有 hardening 测试；这些测试在候选自有测试阶段运行。
13. **固定时钟**：所有评估测试用 `time.Unix(1_900_000_000,0)`（2030-03-17）；`deadline`
    用 +10 分钟、信封 exp +2 分钟，避免实际运行日期影响。Node/Cluster 的 `Now/Clock`
    都是可注入的。
14. **`gofmt` 与 BOM**：PowerShell `Set-Content -Encoding UTF8` 在 Windows PowerShell 5
    会写 BOM；Go 编译器能容忍文件首 BOM，但更稳妥是 Python/apply_patch 写 UTF-8 无 BOM，
    并跑 `gofmt -w`。现交付 Go 文件均 `gofmt -l .` 为空。

## 4. 已知局限（不夸大）

- **Linux/Docker 未实际运行**：本机无 Docker；`environment/Dockerfile` 已提供、语法和
  依赖可审，但本交付的实测数据全部来自 Windows 11 + Go 1.24.2。测试不使用平台 shell 或
  OS 专属路径分隔写死，切 Linux 时 `filepath.FromSlash` 等仍适用；需要 reviewer 在
  Docker 中复核并追加 JSON。反斜杠 key 在 Linux 上不会被路径分隔解析，但按题面语法
  仍必须 4xx，hidden 测试正是这样要求。
- **nonce 缓存为进程内**（参考实现）：允许在 envelope 过期后清理；跨重启不保存已用
  nonce。参考通过 fence 单调性防止重启后旧版本复活；E1 的 single-use 要求限定在
  同一运行进程的验收范围。若要求跨重启严格 single-use，可进一步持久化缓存（超纲）。
- **nonce 去重只在进程内**，不要求所有副本共享；每个副本各自缓存，网关对每个副本用
  同一 nonce 的不同 audience 信封，靠 aud 绑定隔离。
- **gateway 的 per-key fence 计数在内存**，这是 starter 原有性质，不在修复范围；新
  gateway 面对已有副本不在验收范围。
- **崩溃一致性**：WAL 写入后 Sync、anchor 原子 rename；未模拟断电窗口、未做目录 fsync
  压力测试；只验证正常 Close/reopen 与离线篡改检测。
- **读路径无认证/TLS**、DoS 本身、密钥被实时窃取、内存取证不在 scope（见题干威胁模型）。
- **WALKey 长度**：参考要求恰好 32 字节；若候选实现用其他 ≥16 字节策略，只要 hidden
  的 32 字节密钥场景行为正确仍可通过；题面把 32 字节列为标准配置。
- **内部 Codex 试做的模型身份**：配置请求 `gpt-6.3-astra`、reasoning high，经运营者
  provider；无法独立验证该 id 的上游真实版本或是否属于客户认可的“主流强模型”。结果
  如实归档、`launch_meta.json` 已标不确定性；若客户不认可，以用户侧外部模型结果为准。
- **不含真实生产数据/客户数据/凭证**；所有攻击只在本地隔离进程，不能用于外部系统。
- **未提交平台、未改其它订单或记忆文件、未调用 ClawHunt/GitHub/飞书**。


## 2026-12-27 10:42 +08 — 外部真实 GLM-5.4 试做回传与官方判分（最终）

- 用户交回 WorkBuddy 中 **GLM-5.4** 的 22845 作答 zip/patch（原件独立归档 `attempts/external_workbuddy_glm_20261227/`，zip 22 文件与 WorkBuddy 最终 starter 逐字节一致）。主 Agent 只读确认 WorkBuddy session model=`glm-5.4`，原样归档 transcript（sha256 ca2a61d2…）。
- 主 Agent 实际运行官方 verifier：exit=0、accepted=true、**总分100.0/100.0**（行为80/80含13/13安全+7/7回归；工程20/20；blocking=[]）。此前“等待外部试做”的状态被本条替换。不采用/不改写结果。内部 Codex alias 仍仅作补充，外部 GLM-5.4 是真实外部证据。
