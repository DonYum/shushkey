# ADR-001｜技术选型与架构决策记录（Go 核心库 + 零依赖 TS 检测包 + 开放 4 接口 Host 协议）

[English](../../design/adr-001-tech-stack.md) | 简体中文

- **状态**：已采纳（2027-01-01）
- **开源协议**：MIT License
- **关联文档**：[`v1-architecture.md`](./v1-architecture.md)、[`../research/`](../research/README.md)

---

## 1. 决策结论

`shushkey` V1 采用 **方案 B（纯 Go 核心库/单二进制 CLI + 共享 `rules.json` 的极轻零依赖 TypeScript 前端检测包 + 开放 4 接口 Host HTTP 协议）**，开源协议为 **MIT**。

具体分工：
1. **Go（目标 Go 1.24+，核心包零第三方依赖）**：实现核心库（`detect`、`vault`、`token`、`redact`、`runner`）、单机加密存储（`store/local`）以及可复用的 `cobra` 命令树与独立单二进制 CLI（`cmd/shushkey`）。
2. **TypeScript（零运行时依赖，<10KB gzipped）**：实现浏览器/桌面/移动端通用的前端实时检测与改写预览包（`js/detect`），与 Go 核心库共享同一份规则真源 `rules/rules.json` 与跨语言 Golden Test 用例集。
3. **开放 Host HTTP 协议（4 个标准接口）**：标准化「创建/授权、能力令牌换取解密、撤销、审计查询」协议，使 Go 以外的任意多智能体系统（Python、Node、Rust 等）都可直接对接 `shushkey` 单二进制 CLI。

---

## 2. 备选方案对比（Go vs 全 Rust vs Rust-WASM + Go 混搭）

立项选型时，团队重点对比了三条技术路径，并实测核验了行业同类项目的真实语言分布。

### 2.1 同类标杆项目语言事实核验
- **Go**：HASP（`gethasp/hasp`）、iron-proxy（`paradigmxyz/iron-proxy`）、agent-secrets（`joelhooks/agent-secrets`）
- **Rust**：fnox（`jdx/fnox`）、OneCLI（`onecli/onecli`）
- **Python / TS**：Seedguard（Python）、secretgate（TypeScript）

结论：安全基础设施工具在 Go 与 Rust 之间并驾齐驱，且与 `shushkey` 底层消费内核最接近的 **HASP** 和 **iron-proxy** 均为 Go，说明 Go 在该领域完全经过实战验证。

### 2.2 三套方案横向权衡

| 维度 | 方案 A（全 Rust 引擎 + Host HTTP 协议） | 方案 B（纯 Go 核心库/CLI + 同步 TS 检测包，**已采纳**） | 方案 C（Rust `detect` 编 WASM + Go 其余全栈） |
|---|---|---|---|
| **Go 宿主平台集成** | 服务端需另写状态/验签胶水，且执行机/容器需额外部署并维护第二个独立二进制（新增三方版本兼容矩阵） | Go module 直接钉版本嵌入复用 DB/KMS；`cobra` 命令树可直接编入宿主既有 CLI，**零新服务、零双二进制** | Go 后端可通过 `wazero`（无 CGO）跑同一份 `.wasm`，但构建链增加 Rust + WASM 目标 |
| **前端粘贴瞬间拦截（早于草稿）** | 需打包 WASM；Chrome 限制 >4KB WASM 主线程只能异步编译，存在首屏未就绪时的首拍竞态；React Native/Expo 无法原生运行 | **同步 0 延迟加载**（<10KB），Web / Desktop / Mobile（Expo/RN）全端统一运行，无异步竞态 | 同左，存在 WASM 异步初始化竞态与移动端缺口 |
| **内存安全（`zeroize`）** | CLI 进程内支持作用域清零 | 在 `exec` 子进程注入威胁模型下，子进程（Node/Python/Chromium）本身不清零内存，CLI 内几毫秒 GC 残留并非真实瓶颈 | 仅覆盖检测层，不改变消费端模型 |
| **多语言生态开放度** | 未来可做 PyO3 / napi-rs 原生绑定 | 单二进制 CLI + 开放 4 接口 Host HTTP 协议已覆盖任意 Python/Node/Go MAS；共享 `rules.json` 便于他语言复用 | `.wasm` 可直接被 Node/Python 复用 |
| **依赖与构建复杂度** | Rust 多架构交叉编译发布流 + 双二进制管理 | **最低**：Go 核心包 0 三方依赖、TS 包 0 运行时依赖、单条构建链 | 中等：需维护 Rust + WASM + Go 双工具链 |

---

## 3. 性能量化评估（为什么性能不是选 Rust 的理由）

针对 `shushkey` 的 4 条核心路径做量级拆解后，性能在所有路径上均远非瓶颈；唯一可能造成卡顿的是算法/正则写法，而不是语言本身：

1. **前端粘贴实时检测（唯一人眼可感知路径）**：
   - 典型输入几十字到几十 KB（`.env` 或报错片段）。规范无回溯正则 + 关键词扫描在 V8 下扫描 10KB 文本仅需 **1–2ms**（远低于 16ms 帧预算）。
   - 防 ReDoS 策略：禁止嵌套量词、按行切分扫描、单次长度上限保护 + 专项 ReDoS 单测。
2. **服务端加解密、能力令牌验签与存储读写**：
   - 单次任务拉取频率极低（个位数次）。Go 标准库 AES-256-GCM 走 CPU AES-NI 硬件加速，吞吐为 GB/s 级（单次微秒级），99% 耗时落在一次内网 HTTP + DB 主键查询（合计约 5–10ms），换 Rust 无可感知差异。
3. **CLI `exec` 11 编码流式输出脱敏（吞吐最高路径）**：
   - 典型 1–5 个凭据展开 11 种编码约 10–50 个模式串；采用 **Aho-Corasick 自动机（单趟线性 $O(n)$ 扫描 + 常量内存滑动窗口）**，Go 可达 **数百 MB/s**，远超构建脚本与浏览器日志输出速率。关键在算法（禁止对 50 个模式循环 `ReplaceAll`），而非语言。
4. **CLI 冷启动**：
   - Go 单二进制冷启动约 **5–10ms**，相对启动 Playwright/Node/Python 或网络往返可忽略不计。

---

## 4. 开源协议选择（MIT）

选定 **MIT License**：许可极简、对商业与开源多智能体平台嵌入式引入（Go module / npm）零法务摩擦，利于生态快速采用。
