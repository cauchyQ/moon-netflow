# MoonNetFlow 开发历程与心得

> 2026 MoonBit 国产基础软件开源大赛（OSC 2026）参赛项目 · 可解释性说明

## 1. 选题：为什么是 NetFlow

网络设备把经过的流量聚合成"流记录"（五元组、字节数、包数、起止时间），通过 UDP 上报——这就是 NetFlow。
解析这些数据报是流量审计、异常检测、带宽计费的基础设施。选它有三个理由：

1. **生态空白**：MoonBit 生态里已有若干 HTTP/序列化/数据工具库，但网络遥测协议解析仍是空白；
2. **协议有真实复杂度**：v5 是固定格式，v9 是"自描述"——字段由模板在运行时声明，还要处理模板过期、重传、
   未过期重定义、选项模板携带采样率、序号缺口。足够撑起一个有工程价值的库，而不是玩具；
3. **边界清晰、可独立验证**：RFC 3954 与 Cisco v5 格式说明公开，可以用 Python 写一个零共享代码的
   独立解码器做逐字段交叉核对——这让"AI 辅助开发"的正确性有硬约束，而不是靠自信。

明确不做的：IPFIX（v10）、sFlow、流存储、告警投递、GUI。范围写进申报书与 README，避免摊大饼。

## 2. 架构与模块划分

依赖方向严格分层，下游不反向依赖 CLI：

```
wire.mbt / model.mbt      大端读写器、FlowRecord 模型、错误类型、IP/MAC/协议名格式化
  ├─ v5.mbt               v5 头 + 记录解码（含采样模式）
  ├─ v9.mbt / fields.mbt  v9 流集分帧、模板/选项流；117 个 IANA 字段类型码字典
  ├─ templates.mbt        模板缓存：TTL、合法重传、重定义冲突、容量逐出
  ├─ limits.mbt           资源上限与畸形包防御
  ├─ audit.mbt            审计事件（模板生命周期/缺口/畸形）与分类摘要
  └─ collector.mbt        Parser 状态机：跨数据报缓存、序号检查、采样还原、统计
       ├─ report.mbt      聚合：Top-N/时间桶/直方图/会话矩阵/时长
       ├─ export.mbt      CSV/JSON/JSONL/Prometheus
       ├─ replay.mbt      MOONFLOW1 捕获容器与回放
       ├─ metrics.mbt     多导出器会话表（按来源地址隔离）
       └─ filter.mbt      流过滤器（v4/v6 前缀、端口、协议、阈值）
encoder.mbt / scenarios.mbt  合成编码器与 13 种固定种子场景（测试与联调用，与解码器对偶）
cmd/{main,collect,bench}     CLI（js）、UDP 采集（native）、基准
```

几条关键决策：

- **错误是检查效果**：`NetflowError` 用 `suberror` 表达全部失败分类；`Parser::feed` 在边界处吞掉
  错误计入统计与审计，保证采集器不因单个坏包停机。
- **解码/编码对偶**：编码器不是测试附件，而是场景生成、基准和调用方联调的一等公民。
- **JS 与 native 各司其职**：离线 CLI 固定 js 后端（用 Node 读文件，跨平台无需 C 编译器），
  UDP 采集单独放在 native-only 的 `cmd/collect`，避免 socket 依赖拖累 js 构建。
- **场景可复现**：固定种子 LCG，失败可以逐字节重放。

## 3. 开发过程与踩坑记录

按 M1→M4 推进：M1 模型 + v5 + 字节级向量 + Python oracle；M2 v9 流集 + 字段字典 + 模板缓存；
M3 采集器 + 报告 + CLI；M4 编码器 + 场景 + 基准 + CI。之后按评审要求补齐了多导出器表、过滤器、
黑盒测试与属性测试、采样还原的端到端闭环。

真实踩过的坑（都在提交历史与验证报告里）：

1. **js 后端 async main 的 stdout writer 在 Windows 上抛 `WriterError.TransportError`**，
   连 `println("hello")` 都崩。排查后发现同步 main 走 `console.log` 不受影响——把 CLI 全链路改同步，
   并在 README 说明。
2. **`@env.args()` 在 js/Node 下是完整 `process.argv`**（含 node 可执行路径与脚本路径），
   最初 `[1:]` 把第一个参数切掉了，CLI 永远打印用法。修正为 `[2:]`。
3. **js-only 包不生成 `pkg.generated.mbti`**：native 接口文件对纯 js 包无意义，删掉后
   `moon info` 的 `git diff` 检查反而干净了。
4. **`report` 子命令把 MOONFLOW1 捕获容器当裸数据报喂**，聚合全是 0 且不报错——
   是 CLI 冒烟验证抓出来的，改成走 `replay_capture` 容器路径。
5. **场景生成里数据流集硬编码模板 id 256**，新场景用 300/400 时解码 0 条记录——
   被新增的黑盒断言当场抓住。
6. 几个 MoonBit 细节：FFI 指针参数需要函数级 `#borrow(data)` 标注而非类型后缀；
   `0x00.to_byte()` 会被词法当成十六进制小数点；跨包的 `mut` 字段只读，需要在库内提供方法。

## 4. AI 工具的使用方式

这个项目大量使用 AI 辅助（代码生成、测试补全、文档撰写），边界是这样划的：

- **由人决定**：选题、范围（不做什么）、模块边界、验收门禁（deny-warn / fmt / oracle / CI）、
  发布与许可证合规。
- **AI 承担**：样板代码初稿、字段字典条目、测试用例与场景构造、文档与 CLI 文案。
- **正确性不靠 AI 的自述**：每条解码路径都有手工构造的字节级向量；v5/v9 输出必须与 Python
  oracle **逐字段一致**才算通过；编码器与解码器互为对偶；CI 对每次推送强制运行全部检查。
  验证过程本身也写成了 `docs/VERIFICATION.md`（29 项 CLI 冒烟 + 测试矩阵 + oracle 结果）。

实践中最大的体会：**AI 写得快，但"AI 说它对了"不算证据**。真正省时间的是先建好
"向量 + 独立 oracle + CI"这套机器，之后每轮改动都能自动回答"有没有回归"。

## 5. 质量工程现状

- 75 个测试：白盒（字节级向量/模板/采集/聚合/过滤）+ 黑盒（仅公共 API）+ quickcheck 属性测试；
- CI（GitHub Actions）：`moon fmt --check`、`moon check --deny-warn`（native+js）、
  `moon test --deny-warn`（native+js）、oracle 逐字段核对、场景冒烟、基准、`moon info` 接口文件检查；
- 发布：mooncakes.io `cauchyQ/moon-netflow`（0.1.0 → 0.1.2），带 `CHANGELOG.md`；
- 4433 行有效生产代码（不含测试/注释/空白/内嵌 JS），逐模块行数见 `docs/DESIGN.md`。

## 6. 心得体会

- MoonBit 的模式匹配、`suberror` 检查错误、`mbt.md` 文档测试和一体化工具链（fmt/check/test/info）
  做库很顺手；跨后端（native/js）一致性大部分时候不用操心，出问题的都是 FFI 与运行时边缘。
- 协议解析这种"规范明确"的领域特别适合 AI 辅助 + 独立验证的组合：规范是裁判，oracle 是尺子。
- 下一阶段路线：IPFIX（v10）支持、fuzz 入口、每个导出器的速率统计、采集端优雅退出与指标导出。
