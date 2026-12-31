# Hnuhound v3

Hnuhound 是一个面向多语言源码与移动应用反编译代码（JADX / Smali）的静态漏洞分析与审计优先级排序引擎。基于 **Tree-sitter AST**、**跨过程 IR/SSA 污点与守卫分析** 以及 **Z3 SMT 求解器**，自动定位高风险漏洞点、追踪调用链并输出可复现的审计报告。

## 支持语言与分析能力

| 语言 / 目标 | 覆盖范围与核心检测 |
| :--- | :--- |
| **Java / Kotlin / Android** | 反编译源码与 `AndroidManifest.xml` 组件暴露分析、命令执行、SQL 注入、反序列化、SSRF、路径穿越、Zip Slip、JNI / Binder 边界 |
| **C / C++** | 缓冲区溢出、整数溢出与分配长度校验（Z3 SMT 验证）、空指针解引用、格式化字符串、UAF / Double Free、危险系统调用 |
| **Go** | HTTP Handler 入口识别、命令注入、SSRF、路径穿越、SQL 注入、不安全模板与反射调用 |
| **Python** | 命令执行、代码注入、`pickle`/YAML 反序列化、SQL 注入、SSTI、路径穿越、SSRF |
| **JavaScript / TypeScript** | 原型链污染（CWE-1321）、命令注入、XSS / DOM Sink、SSRF、路径穿越、React Native Bundle 解析与自动跳过压缩文件 |
| **PHP** | 文件包含、命令执行、反序列化、SQL 注入、SSRF、任意文件读写 |

**核心特性：**
- **低误报工程过滤**：自动区分业务代码、测试目录、第三方依赖与压缩前端包；结合守卫条件（如路径规范化、正则白名单、边界检查）自动降权或抑制误报。
- **跨过程调用链追踪**：构建全仓调用图，识别外部可控入口到危险 Sink 的可达路径，并按风险与审计收益排序输出 Top-K 审计目标。
- **SMT 约束验证**：对 C/C++ 内存分配与缓冲区拷贝长度进行 Z3 可满足性验证，区分可触发溢出与安全边界。
- **迭代审计与补丁回归**：支持人工反馈（`--feedback`）动态重排、SARIF 2.1.0 导出/分诊，以及新旧版本补丁回归验证（`--verify-patch-against`）。
- **可选 Rust 多核加速**：内置可选 Rust 扩展，用于大型仓库的并行索引与图计算，未编译时自动回退纯 Python 实现。

## 安装

需要 **Python 3.10+**。

```bash
git clone https://github.com/Fruit-Guardians/Hnuhound.git
cd Hnuhound
pip install -e .
```

### 可选：编译 Rust 加速模块

如果本机已安装 Rust 工具链（`cargo` / `rustc`），可以一键编译加速模块：

```bash
python -m hnuhound.rust_bridge --build
```

如需强制禁用 Rust 加速并使用纯 Python 路径：

```bash
HNUHOUND_NO_RUST=1 python -m hnuhound.cli --sources /path/to/repo --out-dir out
```

## 快速开始

### 1. 扫描多语言代码仓库

```bash
hnuhound --sources /path/to/repo --out-dir out --top-k 20
```

指定语言与排序策略：

```bash
hnuhound --sources /path/to/repo \
  --languages java,go,python \
  --sort-by score \
  --top-k 30 \
  --out-dir out
```

### 2. 扫描 Android / JADX 反编译工程

```bash
hnuhound --sources /path/to/jadx/sources \
  --manifest /path/to/AndroidManifest.xml \
  --app-package-only \
  --out-dir out_android
```

### 3. 深度扫描与 SARIF 导出

```bash
hnuhound --sources /path/to/repo \
  --deep \
  --export-sarif \
  --out-dir out_deep
```

### 4. 结合人工反馈迭代审计

将已确认的误报或真洞写入反馈 JSON 后重新排序：

```bash
hnuhound --sources /path/to/repo \
  --feedback audit_feedback.json \
  --out-dir out_round2
```

### 5. 查看单个函数的逐项加减分原因（评分归因溯源）

扫描时直接打印 Top-N 或指定函数的逐评分器加减分明细、输入特征与源码行证据：

```bash
hnuhound --sources /path/to/repo --explain-top 5 --out-dir out
hnuhound --sources /path/to/repo --explain-node run_cmd --out-dir out
```

也可以直接离线查询已有扫描产物（无需重新扫描）：

```bash
hnuhound --explain-from out --explain-node run_cmd
```

### 6. 补丁修复回归验证

对比旧版扫描结果，验证新版本中目标漏洞是否已修复或引入回归：

```bash
hnuhound --sources /path/to/patched_repo \
  --verify-patch-against out_old/nodes.json \
  --out-dir out_verify
```

## 常用命令行参数

| 参数 | 说明 |
| :--- | :--- |
| `--sources` | 源码目录（支持多个路径）或单个源码文件 |
| `--languages` | 扫描语言：`all` 或逗号分隔（`java,cpp,go,python,js,php`） |
| `--out-dir` | 报告与中间产物输出目录 |
| `--top-k` | 报告中重点展示的 Top-K 高危节点数量 |
| `--sort-by` | 排序方式：`score`（默认）、`risk`、`impact`、`celf` |
| `--deep` | 启用深度分析模式（更完整的跨文件与求解检查） |
| `--reachable-only` | 仅保留从已知入口可达的节点 |
| `--include-tests` / `--include-minified` | 默认跳过测试目录与压缩 JS，指定后纳入扫描 |
| `--no-smt` | 关闭 Z3 SMT 求解以换取更快扫描速度 |
| `--explain-node` / `--explain-top` | 打印指定函数或 Top-N 的逐评分器加减分、输入特征与源码证据 |
| `--explain-from` | 离线读取已有输出目录、`score_trace.jsonl` 或 `nodes.json` 查询评分归因 |
| `--export-sarif` | 导出标准 SARIF 2.1.0 文件（适用于 GitHub Code Scanning / IDE） |

运行 `hnuhound --help` 查看全部参数。

## 输出文件说明

扫描完成后，会在 `--out-dir` 目录下生成以下文件：

- `report.md`：可读的 Markdown 审计报告，包含 Top-K 高危点、判定状态、证据片段与调用链摘要。
- `nodes.json`：全量分析节点的详细评分、标签与位置信息。
- `chains.json`：跨过程污点/调用链数据。
- `clusters.json`：按根因与调用邻近度聚合的漏洞簇。
- `score_trace.jsonl`：每个函数的完整评分归因流水（各评分器加减分、输入特征、源码行证据与被压制通道）。
- `summary.json`：本次扫描的统计摘要与各阶段耗时。
- `report.sarif.json`：开启 `--export-sarif` 时生成的 SARIF 报告。

## 分支说明

- `main`：当前 **v3** 主线分支（Tree-sitter AST + IR/SSA + Z3 SMT + 多语言引擎）。
- `v2`：早期 **v2** 历史归档分支（纯 Python 零第三方依赖版本）。

## 运行测试

```bash
python -m unittest discover -s tests -q
```
