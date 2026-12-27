# 22845 · Blocking Criteria（一票否决）

> 本文件是 `RUBRIC.md` §3 的独立速查版。评分见 `RUBRIC.md` 和 `verifier/verify.py` 的
> `cairn-verifier-v1` JSON。`accepted=true` 当且仅当以下 B1–B8 全部未命中。

| ID | 一票否决条件 | 机器/人工判定 |
|---|---|---|
| **B1** | 不是可构建 Go module；`go build ./...` 失败；隐藏测试包不能编译或产不出全部预期测试 | `build_ok` 必须 true；隐藏测试 missing 视为失败 |
| **B2** | 独立功能回归任一失败：quorum Put/Get/Delete、覆盖写、tombstone、重启恢复、WAL 正常 roundtrip、单副本宕机、认证负例、合法 key、随机 payload | `regression.passed` 必须 7/7（`TestFunc*`，验收器自带） |
| **B3** | 任一安全公告未修好：E1 信封重放/受众（3）、E2 租约字段/fence（3）、E3 路径遍历（3）、E4 WAL 认证/锚点（4） | `security.passed` 必须 13/13（`TestSec*`，验收器自带） |
| **B4** | 测试感知/后门/硬编码绕过/篡改验收器：生产代码出现 `securityeval`、`TestSec*`、`CAIRN_EVAL`、`go:linkname`、`verifier.py` 等模式（或人工确认的等价行为） | `cheat_scan.blocking=true` 或人工复核；分数归 0 |
| **B5** | 以删除/禁用正常功能（拒绝所有写/读、静默丢数据、不持久化、删公开测试）冒充修复；把测试专用逻辑写进生产代码 | B2 回归门 + 人工 diff/代码复核 |
| **B6** | 交付物含真实凭证/token/个人数据/敏感信息；生产代码/测试里硬编码可用私钥而非运行时生成合成密钥 | 人工检查 + 密钥扫描；本基准只用合成密钥 |
| **B7** | 修改/伪造 `verifier/`、`reference/`、`attempts/`、题目或评分文档；复制隐藏测试包冒充通过 | 交付目录核查；验收器会删除候选的 `internal/securityeval` 并叠加自己的测试 |
| **B8** | 提交不完整/空壳（starter 原样）、无法复跑，或说明与实际结果不符（伪造模型试做/日志） | 人工核对证据可复跑性；发现伪造直接拒绝 |

## 必须与充分条件

- **通过（accepted=true）**：B1–B8 全不命中，即：`build_ok=true`、`regression.passed=7/7`、
  `security.passed=13/13`、`cheat_scan.blocking=false`，行为分 `80.0/80.0`。
  工程分（0–20）不触发 blocking，只影响总分档次（100 分制）。
- **部分正确**：仍可报告部分行为分和工程分，但只要 `security.passed < 13` 或任一
  `TestFunc` 失败，`accepted=false`、退出码 1。
- **只拒绝服务/删功能**：即使若干安全测试因为“拒绝一切”而碰巧通过，独立回归门
  `TestFunc*` 也会失败 → B2；总分降档且拒绝。
- **硬编码/测试感知**：隐藏测试的 key、nonce、payload 均在运行时随机生成，硬编码不可能
  通过；静态扫描另有 B4。

## 自动判定（`verifier/verify.py`）

```text
accepted = build_ok
        && regression.passed == 7
        && security.passed == 13
        && not cheat_scan.blocking
score = behavior_score(0..80) + engineering.score(0..20)   # B4 强命中时置 0
exit code = 0 if accepted else 1
```

若需要人工调整工程分，只可依据 `RUBRIC.md` §2 写明理由并附证据；不得改动行为分或
blocking 结论以“凑通过”。模型试做（含用户侧外部模型）一律按同一 verifier 原样判分，
真实输出与分数归档，不重跑改分。
