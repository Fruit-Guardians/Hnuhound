# Hnuhound

**零第三方依赖的多语言静态代码预处理工具（支持 Java/Android 与 C/C++）**

从 ArkHound 的零 Token 静态测绘层抽离并重构，适用于大规模 Java/Android 及 C/C++ 源码仓库的快速索引、方法/函数级切窗、信息熵排序与紧凑上下文导出。

## 核心能力

- **多语言高速遍历（`hnuhound/fs_walk.py`）**
  - 原地目录剪枝扫描 `.java` / `.kt` 及 `.c` / `.cc` / `.cpp` / `.cxx` / `.h` / `.hpp` / `.hh`。
  - 默认过滤常见第三方 SDK 包（`androidx`、`com/google`、`kotlin`、`okhttp3`、`org/apache` 等）与构建/测试目录，支持 `--include-packages` 白名单收敛。
- **Android Manifest 暴露面关联（`hnuhound/manifest_parser.py`）**
  - 自动探测 `AndroidManifest.xml`，解析 `debuggable`/`allowBackup`/`usesCleartextTraffic`、显式/隐式导出组件、权限与 DeepLink，并映射到对应 Java 类。
- **Java & C/C++ 方法/函数级切窗与打标（`hnuhound/java_parser.py`、`hnuhound/cpp_parser.py`）**
  - 括号匹配自动跳过字符串、字符常量与 C/Java 注释，保留前置 `@Annotation` 与精确行号。
  - Java 关注点：WebView/JSBridge、Intent/DeepLink 输入、File/Zip 路径处理、SQL/ContentProvider、反序列化与反射、TLS/加密配置、动态广播/IPC。
  - C/C++ 关注点：不安全内存拷贝、内存分配与生命周期、IPC/Parcel 反序列化、驱动/内核 I/O、JNI 桥接、命令执行、并发锁同步、文件 TOCTOU、JSON 未校验访问与裸指针转换。
- **信息论排序与 IB 切片压缩（`hnuhound/ranking.py`）**
  - 按构建文件（`CMakeLists.txt`/`BUILD.gn`/`Makefile`/`build.gradle`）或包层级执行零拷贝虚拟分片。
  - 应用 **Shannon Surprisal** 罕见信号提权、**同文件兄弟函数 Guard 缺失惊异度**加权与单文件冷却。
  - 内置保留精确行号的 IB 风格代码切片压缩，折叠冗长日志和注释，方便下游人工审查或接入模型分析。

## 快速开始

纯 Python 标准库（Python 3.10+），无需安装第三方包：

```bash
# 同时预处理 Java + C/C++ 混合源码目录
python -m hnuhound --sources /path/to/src --out-dir ./preprocess_out

# 仅预处理 Java/Android 目录并指定业务包前缀
python -m hnuhound --sources /path/to/java_src --languages java --include-packages com.example.app --top-k 200 --out-dir ./preprocess_out

# 仅预处理 C/C++ 目录
python -m hnuhound --sources /path/to/cpp_src --languages cpp --top-k 200 --out-dir ./preprocess_out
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
