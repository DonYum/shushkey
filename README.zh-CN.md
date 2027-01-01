# shushkey

[English](./README.md) | 简体中文

将临时凭据交给指定任务中的 Agent，聊天记录只保留 `T1` 这样的短句柄。用户可以在任务运行中追加授权，Agent 沿用当前运行令牌，按需将值交给一条子命令。Go 核心库仅依赖标准库，独立 CLI 使用 Cobra，TypeScript 检测包没有运行时依赖。

## 安装

在仓库根目录使用 Go 1.24 或更高版本构建。下文示例在 Bash 中运行。

```bash
go build -o ./shushkey ./cmd/shushkey
./shushkey --help
# 安装到 GOBIN 或默认的 GOPATH/bin
go install ./cmd/shushkey
```

## Quick Start

### 离线查找疑似凭据

```bash
printf '%s\n' 'DB_PASSWORD=demo-42!Example' | ./shushkey scan --json
./shushkey scan README.md
./shushkey scan ./docs
```

`scan` 从标准输入（无参数或 `-`）、文件或目录读取数据。它不会写回文件、请求宿主或创建授权。结果只含路径、从 1 开始的行号、规则 ID、指纹与从 0 开始的半开区间 `[start,end)`。`byte_*` 是 UTF-8 字节偏移，`utf16_*` 是 UTF-16 码元偏移。每次调用生成新的 32 字节随机密钥，指纹取 HMAC-SHA256 输出的前 96 位，只适合在一次调用内去重。请避免在路径中放置敏感信息。

目录遍历跳过子目录 `.git`、符号链接和特殊文件。每个输入上限 4 MiB，超限或读取失败会以非零状态退出，请分批扫描。检测沿用[规则集](rules/rules.json)的匹配数、行长和 PEM 长度限制，可能漏检。命中时仍返回成功，`--json` 无命中时输出 `[]`。

### 本地跑通一次交接

以下示例只用合成值。在一个终端中启动回环服务，为同一个 Agent 签发一次运行令牌。演示将操作员和 Agent 放在同一操作系统用户下，生产环境应隔离两者。

```bash
(
  set -eu
  umask 077
  demo=$(mktemp -d)
  export SHUSHKEY_HOST_URL=http://127.0.0.1:8787 SHUSHKEY_SCOPE_ID=task
  SHUSHKEY_HUMAN_TOKEN=$(openssl rand -hex 32)
  export SHUSHKEY_HUMAN_TOKEN
  SHUSHKEY_MASTER_KEY=$(openssl rand -hex 32) \
  SHUSHKEY_SIGNING_KEY=$(openssl rand -hex 32) \
    ./shushkey serve --dir "$demo/db" --cap-file "$demo/run" \
      --grant-scope task --agent worker --run attempt &
  pid=$!
  trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true; rm -rf "$demo"' EXIT
  for i in {1..100}; do
    if [ -s "$demo/run" ]; then break; fi
    sleep 0.05
  done
  cap=$(cat "$demo/run")
  agent() (
    unset SHUSHKEY_HUMAN_TOKEN SHUSHKEY_MASTER_KEY SHUSHKEY_SIGNING_KEY
    export SHUSHKEY_CAPABILITY_TOKEN="$cap"
    exec ./shushkey "$@"
  )
  printf %s 'demo-one' | ./shushkey add --agent worker --run attempt
  agent exec --map KEY=T1 -- sh -c 'printf "%s\n" "$KEY"'
  printf %s 'demo-two' | ./shushkey add --agent worker --run attempt
  agent exec --map KEY=T2 -- sh -c 'printf "%s\n" "$KEY"'
  ./shushkey revoke T1
  ./shushkey audit T1
)
```

两次 `add` 依次输出 `T1`、`T2`，两次子命令的输出均为 `[REDACTED]`。需要桥接 Playwright MCP 时，在上述撤销前、已安装并信任 MCP 的环境中运行以下命令。CLI 会追加 `--secrets <path>`，以 `0600` 创建 dotenv 文件，子进程看不到 `SHUSHKEY_*` 环境变量。dotenv 值禁止原始 CR、LF 和 NUL，多行值可用 `--file-map` 传入 raw 文件。

```bash
agent exec --map A=T1 --map B=T2 --dotenv-flag=--secrets -- npx --no-install @playwright/mcp
```

## 架构

```mermaid
flowchart LR
  UI[输入框] --> TS[TS detect]
  TS -->|用户确认后创建| Host[hostapi]
  Host -->|返回句柄| Chat[会话]
  Chat -->|T1 / T2| Agent[运行中的 Agent]
  Agent --> CLI[shushkey exec]
  CLI -->|运行令牌与句柄| Host
  Host --> Vault[vault 授权与审计]
  Vault --> Store[加密存储]
  Host -->|短期值| CLI
  CLI --> Runner[runner]
  Runner -->|环境变量或私有文件| Child[受信子进程]
  Child -->|stdout / stderr| Mask[redact]
  Mask --> Agent
  Scan[shushkey scan] --> Go[Go detect]
  Rules[rules.json] --> TS
  Rules --> Go
```

## 嵌入 Go 宿主

已有 Cobra 根命令可直接挂载同一棵子命令树。

```go
package app

import (
    "github.com/DonYum/shushkey/cmd/shushkey/cli"
    "github.com/spf13/cobra"
)

func Register(root *cobra.Command) {
    root.AddCommand(cli.NewRootCmd())
}
```

HTTP 宿主用 `hostapi.NewHandler(v, signingKey, humanAuth)` 挂载四个接口。`humanAuth` 负责验证用户会话和任务成员关系。宿主用独立的签名密钥调用 `token.Sign`，为运行环境签发绑定工作区、任务、Agent 和运行 ID 的能力令牌。详见 [CLI 与协议说明](cmd/shushkey/README.md)。

## 安全边界

- 宿主可解密凭据。生产环境使用 HTTPS，将主密钥、签名密钥和操作员授权留在宿主。检测和改写应早于草稿保存，避免记录 `detect.Match.Value` 或原始输入。
- 句柄仅在对应作用域内有意义。跨 Agent 或跨作用域请求会被拒绝，拒绝事件归入令牌签名指定的作用域。设置 `--allow-origin` 后，消费时必须传入完全匹配的 `--origin`。浏览器适配器仍需核对实际目标站点。
- 只执行受信程序。11 种表示形式的流式脱敏限制 stdout 和 stderr 意外泄露，无法阻止恶意程序通过网络、其他文件或自定义编码外传。撤销只阻止后续解析，已交付副本和上游凭据仍然有效。
- 正常退出及处理 SIGTERM 时，CLI 覆写并删除临时文件。SIGKILL、断电、文件系统快照和 SSD 写入机制可能留下副本，无法承诺物理擦除。

## 本地验证

```bash
go vet ./...
go test -race -v ./...
(cd js/detect && npm ci && npm run typecheck && npm test && npm run build && npm run size)
```

Unix 上的 [端到端测试](integration/e2e_test.go) 使用本地 HTTP 服务、真实 CLI 与辅助进程，验证运行中补授权、拒绝审计和 `--secrets` 文件清理。TS 构建产物的 ESM 和 CJS 版本各自必须小于 10,240 字节（gzip）。

## 文档导航

### 设计与决策文档（[`docs/zh-CN/design/`](./docs/zh-CN/design/)）
- [ADR-001｜技术选型与架构决策记录（Go vs Rust 量化评估、性能分析、MIT 协议）](./docs/zh-CN/design/adr-001-tech-stack.md)
- [V1 详细技术设计稿（数据模型、能力令牌、开放 4 接口协议、检测/前端规范、11 编码脱敏与测试矩阵）](./docs/zh-CN/design/v1-architecture.md)

### 前期调研文档（[`docs/zh-CN/research/`](./docs/zh-CN/research/README.md)）
- [调研总览与一页纸结论](./docs/zh-CN/research/README.md)
- [01｜立项背景与真实痛点拆解](./docs/zh-CN/research/01-background-and-problem.md)
- [02｜行业 4 大流派与 20+ 代表项目全景调研](./docs/zh-CN/research/02-industry-landscape.md)
- [03｜开发者真实痛点：模型拒单、明文落盘与 Vault 为什么输给聊天框](./docs/zh-CN/research/03-developer-pain-points.md)
- [04｜三条技术路线横向对比与 5 大场景实测反馈](./docs/zh-CN/research/04-architecture-tradeoffs.md)
- [05｜差异化定位、安全圈 3 大质疑与命名核验](./docs/zh-CN/research/05-positioning-security-and-naming.md)
- [06｜V1 架构与产品设计底线清单](./docs/zh-CN/research/06-v1-design-principles.md)
- [07｜浏览器 / Playwright Agent 自动登录专项调研](./docs/zh-CN/research/07-browser-agent-login-secrets.md)
- [08｜聊天框实时凭据检测与粘贴改写踩坑调研](./docs/zh-CN/research/08-realtime-secret-detection-pitfalls.md)

## License

[MIT](./LICENSE)
