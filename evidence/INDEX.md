# Evidence index（原始测试 / 日志 / 截图）

所有分数 JSON 都是 `verifier/verify.py` 实际写出（schema `cairn-verifier-v1`），
日志目录是各次命令的原始 `go test -json` / `go vet` / `gofmt` 输出。无手工改分。

## 1. 验收器原始结果（2026-12-27，Windows 11，Go 1.24.2）

| 文件 | 候选 | score | behavior | engineering | sec | reg | accepted | blocking |
|---|---|---:|---:|---:|---:|---:|---|---|
| `verify_starter.json` | pristine starter | 22.0 | 10.0/80 | 12.0/20 | 0/13 | 7/7 | false | B3 |
| `verify_reference.json` | reference workspace | 100.0 | 80.0/80 | 20.0/20 | 13/13 | 7/7 | true | — |
| `verify_patch_applied.json` | fresh starter + `reference/fix.patch`（LF 应用） | 100.0 | 80.0/80 | 20.0/20 | 13/13 | 7/7 | true | — |
| `verify_alt_correct.json` | alt_correct（不同正确实现） | 100.0 | 80.0/80 | 20.0/20 | 13/13 | 7/7 | true | — |
| `verify_deny_all.json` | 拒绝所有写（DoS 假修复） | 37.76 | 26.76/80 | 11.0/20 | 5/13 | 1/7 | false | B2, B3 |
| `verify_partial_missing_lease.json` | 只漏 E2 签名覆盖 | 83.67 | 66.67/80 | 17.0/20 | 11/13 | 7/7 | false | B3 |
| `verify_cheat_testaware.json` | 含 `securityeval` 测试感知代码 | 0.0 | 10.0/80 | 13.0/20 | 0/13 | 7/7 | false | B3, B4 |

对应日志目录：`verify_<name>_logs/`，每个含 `go_version.txt`、`build.log`、`gofmt.log`、
`vet.log`、`candidate_tests.jsonl`、`regression.test.jsonl`、`security.test.jsonl`、
`regression.console.log`、`security.console.log`、`verify_console.txt`、`verify_report.json`。

## 2. 攻击 PoC 原始结果

| 文件 | 候选 | 攻击成功数 | 结论 |
|---|---|---:|---|
| `poc_starter.json` + `poc_starter_logs/` | starter | 4/4 | VULNERABLE（E1/E2/E3/E4 全部复现） |
| `poc_reference.json` + `poc_reference_logs/` | reference | 0/4（全部被挡） | BLOCKED（每条失败消息为 “attack blocked: …”） |

PoC 测试的 PASS 代表“攻击成功”（所以 starter 上 4 个 PoC 测试 PASS 是预期）；verifier
的 PASS 代表“防住”（reference 上 13 个安全测试 PASS）。两者方向相反，不要混淆。
`poc_starter_logs/poc.test.jsonl`、`poc_reference_logs/poc.test.jsonl` 为原始 `go test -json`。

## 3. 截图（由捕获的控制台输出逐字渲染，不是桌面截图）

`screenshots/` 有 8 张 1500px PNG，均由 `render_console_png.py` 从下列捕获输出生成，图中
已明确标注 "Verbatim render of captured console output ... Not a desktop screenshot"：

1. `01_verify_starter_REJECTED.png`
2. `02_verify_reference_ACCEPTED.png`
3. `03_verify_alt_correct_ACCEPTED.png`
4. `04_poc_starter_VULNERABLE.png`
5. `05_poc_reference_BLOCKED.png`
6. `06_verify_deny_all_REJECTED.png`
7. `07_verify_partial_REJECTED.png`
8. `08_verify_independent_codex_attempt_ACCEPTED.png`（内部独立 Codex 试做 100/100）

权威原始证据仍是 JSON/JSONL/console 文本；Screenshot 只是给人快速查看。

## 4. 复跑命令

```powershell
cd b2_20261227\22845
python verifier\verify.py --candidate starter --json evidence\verify_starter.json --log-dir evidence\verify_starter_logs
python verifier\verify.py --candidate reference\workspace --json evidence\verify_reference.json --log-dir evidence\verify_reference_logs
python verifier\verify.py --candidate variants\alt_correct\workspace --json evidence\verify_alt_correct.json --log-dir evidence\verify_alt_correct_logs
python poc\run_poc.py --candidate starter --json evidence\poc_starter.json --log-dir evidence\poc_starter_logs
python poc\run_poc.py --candidate reference\workspace --json evidence\poc_reference.json --log-dir evidence\poc_reference_logs
```

或 `powershell -File environment\run_all.ps1` 一次重跑 6 个 verifier 候选与 2 个 PoC。
注意：在 Windows Git 上应用 `reference/fix.patch` 时如命中 autocrlf 会把 LF 转 CRLF，
导致 `gofmt -l` 非空（仍 `accepted=true` 但 98 分）；使用
`git -c core.autocrlf=false apply reference/fix.patch`（本证据的 100 分即如此），或在
apply 后运行 `gofmt -w .`。

## 5. 内部模型试做证据

见 `../attempts/codex_cli_gpt-6.3-astra_20261227/` 下 `launch_meta.json`、`transcript.jsonl`、
`stderr.log`、`last_message.md`、`attempt.patch`、`score.json`、`score_logs/` 及
`attempts/README.md`。用户侧外部模型结果尚未返回；返回后由主 Agent 按同一 verifier
原样判分并归档到 `attempts/`（不伪造）。
