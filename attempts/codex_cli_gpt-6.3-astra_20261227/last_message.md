已完成四组安全修复，并补充回归测试。

- **E1**：信封签名覆盖 audience 等授权字段；副本校验 audience，并以并发安全、按过期时间清理的 nonce 缓存阻止重复应用。
- **E2**：租约签名覆盖 key、holder、deadline 和 fence；store 拒绝低于已接受 fence 的写入，恢复时也验证 fence 顺序。
- **E3**：网关、副本和 store 统一校验对象 key；路径规范化并限制在 `chunks` 下，写入与删除会检查目录符号链接。
- **E4**：WAL 记录改用 `WALKey` 做 HMAC 链认证，并增加独立认证尾锚。错误密钥、损坏或缺失记录、截断、尾部垃圾及锚点不匹配都会导致恢复报错。

修改文件包括 `internal/wire/{envelope.go,lease.go,wire_test.go}`、`internal/wal/{wal.go,wal_test.go}`、`internal/store/{store.go,store_test.go}`、`internal/replica/{server.go,server_test.go}` 和 `internal/cluster/client.go`。

已运行 `gofmt`、`gofmt -l .`、`go build ./...`、`go vet ./...` 和 `go test ./... -count=1`，检查均通过。Go 工具在命令结束后仍输出 VCS 状态诊断，但各命令退出码为 0。剩余局限是 WAL 写入与锚点更新之间的崩溃一致性窗口，文档说明该场景不在压力测试范围内。