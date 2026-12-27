# 22845 · Cairn 安全修复题 · 干净 solver 包

本包只包含：

- `TASK.md`：完整题面、威胁模型、四组安全公告（E1–E4）及兼容性/评分摘要。
- `starter/`：带真实缺陷的初始 Go module（原样；包含它自己的公开测试、README 和 docs）。
- 本说明。

**不含**：参考解、`reference/`、`verifier/`、隐藏测试、隐藏测试名/期望、答案 patch、任何试做记录或评分输出。

## 让独立模型试做

把 `starter/` 复制到一个隔离目录后（推荐），让解题方只读 `TASK.md` 并修改那份 workspace：

```powershell
Copy-Item -Recurse starter C:\temp\22845_solver_attempt_workspace
# 把 TASK.md 交给模型；模型只在 C:\temp\22845_solver_attempt_workspace 内工作
```

要求解题方：只改自己的 workspace；不联网、不引入依赖；运行 `gofmt -l .`、`go build ./...`、
`go vet ./...`、`go test ./... -count=1`；完成后交回整个 workspace（或相对 starter 的 patch）。
不要给解题方看本交付目录的 `verifier/`、`reference/`、`attempts/`、`evidence/`、`variants/`。

## 评分方法（评测方在包外执行）

1. 在真实返回的 workspace 上运行（Python 3.7+、Go 1.24+，离线）：
   ```powershell
   python <交付根>\verifier\verify.py --candidate <返回的workspace> ^
       --json <交付根>\evidence\verify_<name>.json --log-dir <交付根>\evidence\verify_<name>_logs
   ```
   `--baseline` 默认指向交付根的 `starter/`；返回的 workspace 需保留 module 结构
   （含 `go.mod`）。验收器会复制到临时目录、删除候选可能自带的 `internal/securityeval`、
   叠加自己的隐藏测试后运行；不改动原 workspace。
2. 评分：行为分 80（13 个隐藏安全测试 + 7 个独立功能回归；对应 E1 20 / E2 20 / E3 12 /
   E4 18 / 回归 10）+ 工程分 20（gofmt、go vet、新增测试、自带测试通过、范围、无测试感知
   后门）。总分 100。`accepted=true` 的硬条件是行为分 80/80（四组全部修好、回归全过）
   且无 blocking；部分正确可以得分但 `accepted=false`。
3. 退出码 `0` = accepted，`1` = rejected。JSON 内有每个测试的 pass/fail、分组分数、
   blocking 列表和 verdict；这是真实试做判分依据，**不要手工改结果**。
4. 若没有 `go`/`gofmt` 环境：安装 Go 1.24+ 并确保 `go` 在 PATH；验收器会自动选真实
   `go.exe`（避开版本管理器批处理包装的退出码问题）并强制 `GOPROXY=off` 等离线变量。
5. 需要把原始模型对话、最后补丁、命令输出和该 JSON 一并归档；模型身份如实写
   （CLI/版本/配置里的模型 id；无法独立确认的修订版本要标注不确定）。
