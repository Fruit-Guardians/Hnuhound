# Hnuhound

**零第三方依赖的多语言静态代码预处理工具（支持 Java/Android、C/C++、JS/TS 与 PHP）**

从 ArkHound 的零 Token 静态测绘层抽离并重构，适用于大规模 Java/Android、C/C++、JavaScript/TypeScript 及 PHP 源码仓库的快速索引、函数/方法级切窗、信息熵排序与紧凑上下文导出。

## 核心能力

- **多语言高速遍历（`hnuhound/fs_walk.py`）**
  - 原地目录剪枝扫描 `.java`/`.kt`、`.c`/`.cc`/`.cpp`/`.cxx`/`.h`/`.hpp`/`.hh`、`.js`/`.mjs`/`.cjs`/`.jsx`/`.ts`/`.tsx`/`.ets` 以及 `.php`/`.phtml`/`.inc`。
  - 默认过滤常见第三方 SDK 包（`androidx`、`com/google`、`kotlin`、`okhttp3` 等）、`node_modules`、`vendor`、`dist` 与压缩混淆产物（`*.min.js`、`*.bundle.js`、`*.d.ts`），支持 `--include-packages` 白名单收敛与逗号组合的 `--languages`。
- **Android Manifest 暴露面关联（`hnuhound/manifest_parser.py`）**
  - 自动探测 `AndroidManifest.xml`，解析 `debuggable`/`allowBackup`/`usesCleartextTraffic`、显式/隐式导出组件、权限与 DeepLink，并映射到对应 Java 类。
- **四语种函数/方法/路由级切窗与打标**
  - **Java（`hnuhound/java_parser.py`）**：WebView/JSBridge、Intent/DeepLink 输入、File/Zip 路径处理、SQL/ContentProvider、反序列化与反射、TLS/加密配置、动态广播/IPC。
  - **C/C++（`hnuhound/cpp_parser.py`）**：不安全内存拷贝、内存分配生命周期、IPC/Parcel 反序列化、驱动/内核 I/O、JNI 桥接、命令执行、并发锁同步、文件 TOCTOU、JSON 未校验访问与裸指针转换。
  - **JS/TS（`hnuhound/js_parser.py`）**：支持函数声明、箭头函数、类/对象方法、Express/Koa/Fastify 路由处理函数及顶层脚本兜底（自动跳过引号与模板字符串内花括号）；覆盖动态代码执行、命令执行、DOM XSS、SSRF、文件/路径 I/O、SQL/NoSQL、原型链/反序列化、JWT/TLS 配置与 postMessage/WebView。
  - **PHP（`hnuhound/php_parser.py`）**：支持 OOP 类方法、魔术方法（`__wakeup`/`__destruct`）以及传统过程式顶层脚本（`<top-level>` 兜底）；覆盖命令执行、动态求值、反序列化/Phar、动态文件包含、文件读写/上传、SQL 查询、SSRF/XXE、超全局变量输出与认证/加密配置。
- **信息论排序与 IB 切片压缩（`hnuhound/ranking.py`）**
  - 按构建文件（`CMakeLists.txt`/`BUILD.gn`/`Makefile`/`build.gradle`/`package.json`/`composer.json`）或包层级执行零拷贝虚拟分片。
  - 应用 **Shannon Surprisal** 罕见信号提权、**同文件兄弟函数 Guard 缺失惊异度**加权与单文件冷却。
  - 内置保留精确行号的 IB 风格代码切片压缩，折叠冗长日志和注释，方便下游人工审查或接入模型分析。

## 快速开始

纯 Python 标准库（Python 3.10+），无需安装第三方包：

```bash
# 全语言混合扫描（Java + C/C++ + JS/TS + PHP）
python -m hnuhound --sources /path/to/src --out-dir ./preprocess_out

# 仅扫描 JS/TS 与 PHP
python -m hnuhound --sources /path/to/web_src --languages js,php --top-k 200 --out-dir ./preprocess_out

# 仅扫描 Java/Android 并按业务包前缀收敛
python -m hnuhound --sources /path/to/java_src --languages java --include-packages com.example.app --out-dir ./preprocess_out

# 仅扫描 C/C++
python -m hnuhound --sources /path/to/cpp_src --languages cpp --out-dir ./preprocess_out
```

也可本地可编辑安装后直接使用 `hnuhound` 命令：

```bash
pip install -e .
hnuhound --sources /path/to/src --out-dir ./preprocess_out
```

## 输出产物

运行后会在 `--out-dir` 生成三个文件：
- `summary.json`：扫描统计、分语言计数、AndroidManifest 摘要与分片分布。
- `nodes.json`：排序后的结构化函数/方法节点列表（含文件路径、精确起止行号、风险特征标签、分片 ID 与可选压缩代码切片）。
- `report.md`：便于直接阅读的 Markdown 汇总索引。

## 运行测试

```bash
python -m unittest discover -s tests -v
```
