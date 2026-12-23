# MoonNetFlow 验证报告

- 验证日期：2026-12-23
- 验证对象：`cauchyQ/moon-netflow`（提交历史重建后 HEAD，重建前为 `9bb2ddf`/`b0cd9c1`）
- 验证平台：Windows 11（本机）
- 工具链：moon 0.1.20261207 (454d7df 2026-12-07)、moonc v1.0.0-rc2+ca74ebe6d (2026-12-04)、moonrun 0.1.20261207
- 结论：**全部 29 项验证通过，0 失败；68/68 测试通过；有效生产代码 4433 行**

## 1. 验证范围

| 层 | 内容 | 方式 |
| --- | --- | --- |
| 静态 | 格式、编译（默认目标 + js）、构建 | `moon fmt --check`、`moon check --deny-warn`（×2）、`moon build --target js` |
| 单元 | 字节级向量、解码边界、聚合、过滤、编码对偶 | `moon test --target js --deny-warn`（68 个测试） |
| 端到端 | 13 个场景生成 → 回放 → 汇总；8 个子命令冒烟 | CLI（js 后端）逐命令运行 |
| 独立核对 | v5/v9 解码逐字段比对 | `tools/oracle.py`（Python 独立实现，不共享代码） |
| 性能 | 4 种固定工作负载计时 | `moon run --target js cmd/bench` |

## 2. 静态检查

| 命令 | 结果 |
| --- | --- |
| `moon fmt --check` | 通过（0 差异） |
| `moon check --deny-warn` | 0 错误 0 警告 |
| `moon check --target js --deny-warn` | 0 错误 0 警告 |
| `moon build --target js` | 产出 cmd/main、cmd/bench 两个 js 产物 |

## 3. 测试

`moon test --target js --deny-warn`：**Total tests: 68, passed: 68, failed: 0.**

覆盖类别：

- v5 字节级向量（13 个）：头字段、记录数 0/1/30 边界、长度不符、pad 字节、采样模式
- v9 流集分帧：多模板流集、选项模板、企业字段、截断与长度错误
- 模板缓存：超时、重传、未过期重定义冲突、容量逐出
- 采集器：序号缺口、导出器重启、未知模板、畸形包防御
- 聚合：Top-N、时间桶、直方图、会话矩阵、时长统计
- 过滤：IPv4/IPv6 前缀、端口区间、协议与阈值组合
- 编码对偶：IPv6/MAC 解析与格式化互逆、捕获文件拆分与写出互逆、hex 编码互逆
- 场景：IPv6/企业字段/ICMP 突发/v5 采样/序号缺口的解码断言
- 多导出器表：会话隔离、聚合统计、空闲清理

## 4. CLI 端到端冒烟（29/29 通过）

所有命令退出码 0；测试数、oracle 与 bench 见第 5–7 节。子命令冒烟：parse、replay（含 --records）、report（json/table）、stats、audit、export（csv/jsonl/prom）、fields、version、scenarios、mkv9。

## 5. 场景回放矩阵（每条 200 条记录，种子 42）

| 场景 | 数据报 | 记录 | 畸形 | 缺口 | 未知模板 | 说明 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| stable | 10 | 200 | 0 | 0 | 0 | 基线 |
| sampled | 11 | 200 | 0 | 2 | 0 | 插入的选项模板/数据流序号 999，缺口为预期 |
| retransmit | 20 | 200 | 0 | 0 | 0 | 每报重传模板 |
| change | 11 | 200 | 0 | 2 | 0 | 插入重定义模板报（序号 500），缺口为预期 |
| reorder | 10 | 20 | 0 | 1 | 9 | **预期行为**：数据先于模板到达，前 9 报丢弃并计数，最后 1 报（模板+数据）解出 20 条 |
| surge | 10 | 200 | 0 | 0 | 0 | |
| v5 | 7 | 200 | 0 | 0 | 0 | 每报最多 30 条记录 |
| mixed | 9 | 200 | 0 | 0 | 0 | v5/v9 交错 |
| icmp | 10 | 200 | 0 | 0 | 0 | |
| v6 | 10 | 200 | 0 | 0 | 0 | IPv6 模板 |
| enterprise | 10 | 200 | 0 | 0 | 0 | Cisco 企业字段 |
| v5sampled | 7 | 200 | 0 | 0 | 0 | 采样间隔 100 正确还原 |
| gap | 10 | 200 | 0 | **1** | 0 | 注入的序号缺口被正确检出 |

## 6. 独立 oracle 核对

| 命令 | 结果 |
| --- | --- |
| `python tools/oracle.py check-capture verify-stable.cap verify-stable.jsonl` | **ok: 200 v9 records match field by field** |
| `python tools/oracle.py check examples/v5-simple.bin verify-v5.jsonl` | **ok: 2 v5 records match field by field** |

oracle 为 Python 独立实现（仅依据 RFC 3954 与 Cisco v5 公开格式），与 MoonBit 端零共享代码；比对覆盖每条记录的 18 个公共字段。

## 7. 基准（js 后端，本机）

| 工作负载 | 耗时 | 规模 |
| --- | ---: | --- |
| v9-retransmit-replay | 88.8 ms | 10000 条（1000 报，每报带模板） |
| v5-batch-parse | 41.8 ms | 10000 条（334 报） |
| report-aggregation | 271.1 ms | Top-N/协议/时间桶/直方图全量 |
| ipv6-v9-decode | 55.3 ms | 5000 条（250 报） |

## 8. 代码量

有效生产代码 **4433 行**（不含测试、注释、空白、内嵌 JS；逐模块统计见 `docs/DESIGN.md` 第 4 节），超过申报要求的 4000 行。

## 9. 未覆盖项与 CI

- **native 后端**：本机无 C 编译器，`moon check`（默认目标）通过但 `moon test/run` 的 native 路径未在本机执行；`cmd/collect` 的 UDP 采集（socket）仅 native，需在 CI（12-18/12-22 工具链，Linux）验证。
- **CI**：`.github/workflows/ci.yml` 已配置 fmt/check/build/test（native+js 双后端）、v5/v9 oracle 逐字段核对、场景冒烟与 bench；CI 结果尚未运行（仓库未上传，无远端）。
- 原始验证输出存档于会话临时目录 `verify-transcript.txt`（含全部命令输出与回放明细）。
