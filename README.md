# Hnuhound

**零第三方依赖、六学科数学理论驱动的多语言静态代码预处理工具（Java/Android、C/C++、JS/TS、PHP）**

从 ArkHound 的零 Token 静态测绘层抽离并深度重构，将**信息论、概率论、测度论、因果论、博弈论与形式逻辑**的经典论文算法融入零依赖预处理流水线，适用于大规模代码仓的高速索引、函数/方法级切窗、可解释优先级排序、均衡预算分配与紧凑上下文导出。

详细公式与论文出处见 [docs/THEORY.md](docs/THEORY.md)。

## 六大数学支柱与核心能力

1. **信息论（Information Theory）**：
   - **Li & Pan (2016) 二维结构熵（$\Delta H^{2D}$）**：构建跨 Java/C++/JS/PHP 的 import/include 依赖图，自动识别 $\Delta H^{2D} < 0$ 的强耦合分片对。
   - **Tishby 信息瓶颈（IB）切片压缩（2-hop 数据流依赖）**：保留精确行号与汇点变量的 **2-hop 反向数据依赖赋值链**（如 `raw -> mid -> sink`），默认窗口扩展至 100 行，折叠低信息量日志与注释。
   - **Shannon Surprisal & Token 结构熵**：对全仓罕见风险原语自动提权。
2. **概率论（Probability Theory）**：
   - **Pearl (1988) Noisy-OR + 贝叶斯对数几率（Log-Odds）统一校准**：消除多维度重复计分，输出严格有界在 `(0, 100)` 的跨语言统一后验风险分与 `llr_breakdown`。
   - **Robbins / Efron-Morris 经验贝叶斯 Beta-Binomial 收缩**：先估计全仓 Guard 先验 $\text{Beta}(\alpha_0,\beta_0)$，平滑小样本波动并精准捕捉兄弟函数校验遗漏。
3. **测度论（Measure Theory）**：
   - **Stackelberg → CELF 闭环单调次模最大化**：将博弈均衡覆盖率 $x_s^*$ 注入 CELF 分片权重，以 $(1-1/e)$ 近似保证选取高价值多样化 Top-K。
   - **Radon-Nikodym 风险密度比（$d\nu/d\mu$）** + **文件级几何衰减凹加权排名**（规避简单求和的大文件偏差）。
4. **因果论（Causal Inference）**：
   - **Pearl SCM + Arzt et al. (PLDI 2014, FlowDroid) 字段敏感过程内追踪**：追踪局部变量及成员字段路径（`obj.field`/`ptr->field`）从外部输入 → 校验中介 → 汇点的两跳流，自动衰减常量汇点与已消毒路径。
5. **博弈论（Game Theory）**：
   - **Shapley (1953) $O(|S|^2)$ 精确闭式归因**：基于初等对称多项式 DP 精确计算每个节点各风险特征的 Shapley 贡献值（严格满足 $\sum \phi_i = v(S)$）。
   - **Tambe (2011) Strong Stackelberg Security Game**：通过精确注水二分求解各分片的最优攻防均衡覆盖率 $x_t^*$ 与推荐审查配额。
6. **逻辑学与访问控制（Formal Logic & Access Control）**：
   - **Hoare 前置条件 + Kleene 三值逻辑 $K_3$（`VIOLATED` / `UNPROVEN` / `SATISFIED`）**：覆盖全 26 类信号，过滤 55%~68% 安全 RAII/已防护样板。
   - **Son et al. (OOPSLA 2011, RoleCast) & Pradel & Sen (OOPSLA 2018)**：自动检出同角色缺失权限校验、Fail-Open 权限分支、版本放宽闸门以及“函数名声明 $\forall$（ForAll）但循环实现 $\exists$（首个命中即 `return true`）”的量词不匹配缺陷。
7. **计算机科学与软件安全（CS & Software Security）**：
   - **McCabe (1976) 圈复杂度 $V(G)$ & Halstead (1977) 软件科学指标**；**Yamaguchi et al. (2014) 类 CPG 结构模式**；**拓扑消歧双向调用图**；**Nagappan & Ball (2005) Git 变动先验**。
   - **IRIS (ICLR 2025) 私有 Guard 自动挖掘** + **LLMDFA (NeurIPS 2024) / RepoAudit (ICML 2025) 调用链包（`chains.json`）** + **反事实 Git 修复特征挖掘与经验 LLR 自校准（`--mine-git-features` → `learned_priors.json`）** + **可选 `tree-sitter` AST 后端**。
8. **离散微分几何、代数拓扑与张量数学（`hnuhound/geometry_tensor.py`）**：
   - **Forman-Ricci 离散图曲率**：纯整数 $O(|E|)$ 定位负曲率跨模块几何咽喉点（Choke Point）。
   - **Tarjan $H_1$ 调用环检测**：发现互相递归/回调强连通环路。
   - **三阶稀疏张量 CP-ALS 分解**：在 `Shard × Signal × State` 三维张量上通过低秩重构残差检出高阶结构异常。
9. **漏洞数据工程与交互式学习闭环（`hnuhound/data_pipeline.py`，`v1.0.0`）**：
   - **结构骨架 Shingle 去重与根因聚类（`clusters.json`）**：对代码做去行号/去注释/去字面量/去局部变量名的骨架归一化与 3-gram Jaccard 聚类，将重复的 Stub/Proxy 样板折叠为单条根因簇。
   - **PrimeVul (ICSE 2025) 风格洁净配对数据集构建（`--build-paired-dataset` → `paired_dataset.jsonl`）**：仅保留小影响面（$\le 3$ 文件、$\le 80$ 行）、非合并、非测试的聚焦修复提交，做结构哈希去重并严格按时间顺序导出 `(Pre-Fix, Post-Fix)` 反事实对。
   - **无时间泄漏的贝叶斯 MAP Pairwise Learning-to-Rank**：严格按 **70% 历史提交训练 / 30% 未来提交测试** 的时间切分，以领域先验 $w_0$ 为锚点最大化 $\sum \ln\sigma(w^\top \Delta x) - \frac{\lambda}{2}\|w - w_0\|_2^2$，并计算 PrimeVul Pairwise Win-Rate。
   - **交互式反馈重排与同源变体挖掘（`--feedback feedback.json`，Z-Ranking + Variant Hunting）**：读入审查者标注的 `{"tp": [...], "fp": [...]}`，高精度压制误报簇，同时通过 Szymkiewicz–Simpson 重叠度 + IDF 加权信号 + 同类 $K_3$ 违背把全仓同源变体自动顶到前列。
10. **对称反证引擎与误报根因自动诊断（`hnuhound/disproof.py`，`v1.4.0`）**：
    - **调用方防护向下传播（Cousot & Cousot 交集不动点）**：当非入口被调函数的**全部**调用方均已执行鉴权、边界、路径规范化或锁/判空校验时，安全向下传递 `caller_guarded` 负向 LLR（只要存在任一未防护调用方或节点本身 `K3 = VIOLATED` 即绝不误衰减）。
    - **多汇点不可行性反证**：跨 SQL / WebView / 路径 / 命令 / 内存拷贝的全局常量调用方衰减（`all_callers_constant_args`）、客户端代理信任边界反转反证（`client_proxy_stub`）、不可达无源内部辅助函数反证（`internal_unreachable_no_source`）以及只读/出向序列化安全模式反证。
    - **双向证据账本与误报根因诊断器（`--diagnose-fp` → `fp_diagnosis.json`）**：每个节点同时输出 `disproofs` 与 `evidence_balance`（正向/负向/净 LLR），在报告中自动做 Top-40 误报风险健康体检，并对 `--feedback` 中的 `FP` 标注给出可落地的降误报归因建议。
11. **控制论双闭环：静态内部不动点自校正 + 运行时动态重评（`hnuhound/cybernetics.py`，`v1.6.0`）**：
    - **静态内部不动点自校正（零配置默认开启，`run_internal_fixed_point_refinement`）**：将逐块静态扫描视为内部闭环反馈——把第 0 轮全仓扫描新发现的强支撑项目私有 Guard 规范（IRIS 计数 $\ge 5$）、被反证推翻的过期调用方风险撤回、多跳 `VIOLATED` 调用链上推及结构簇内协同置信度，通过 Banach 压缩映射阻尼迭代回写到各块评分，自动收敛至不动点。
    - **离散时间卡尔曼 / 贝叶斯对数几率状态机（`--runtime-trace` + `--state`）**：为每个节点维护潜状态 $(\hat{\theta}_i(t), \sigma_i^2(t))$，兼容通用 `JSON/JSONL` 事件（崩溃/Sanitizer、Hook 实参熵/污点、覆盖命中/冷分支、运行时校验触发）、标准 `LCOV .info` 覆盖率文件及 C/C++/Java 崩溃堆栈文本，按卡尔曼增益 $K_i = \sigma_i^2 / (\sigma_i^2 + R_k)$ 动态修正评分并收缩不确定度。
    - **李雅普诺夫稳定阻尼图扩散**：将观测误差 $\Delta\theta_i$ 按度归一化阻尼系数沿调用图与根因簇平滑扩散（谱半径 $< 1$，不振荡发散），并自动撤销已被运行时证伪的静态反证。
    - **期望信息增益主动探测控制器（`next_probes.json`）**：按 $\text{EIG}(i) = \sigma_i \cdot (\text{Impact}_i / 100) \cdot (0.35 + 0.65 \cdot 4 P_i (1 - P_i))$ 推荐下一轮最值得动态 Hook / Fuzz / 覆盖验证的高价值边界目标，形成“静态先验 → 主动探测 → 运行时观测 → 卡尔曼重排”完整闭环。
12. **精度与信息量优先架构：全仓跨文件 Mini-CEGAR、非代码元数据与增强调用链包（`hnuhound/cegar_refiner.py`，`v1.8.0`）**：
    - **非代码信任边界元数据注入（默认开启，`--no-metadata` 可关）**：自动解析 OpenHarmony `*.idl` 远程 IPC 方法、`sa_profile/*.json`（`foundation`/`distributed`）与 `*.cfg`（`uid`/`caps`/特权权限）、Android `*file_paths*.xml`（宽泛 FileProvider 路径暴露）与 `network_security_config.xml`，以及 Web 全局鉴权中间件，向卡尔曼闭环注入源码之外的新安全上下文。
    - **全仓跨文件按需 Mini-CEGAR 深层精化（默认 `--cegar-rounds 3 --cegar-probes 60`，`--deep` 模式一键提升至 `6 轮 × 80 探针`）**：单遍全仓索引跨文件调用点（含通用短方法名防撞名、类作用域校验与客户端代理排除）和跨文件 `Check*`/`Verify*`/`Validate*`/`Safe*`/`Canonical*` 自定义校验函数体，向卡尔曼闭环注入精确跨过程证据，并将具体调用点 `file:line` 与实参来源写入 `cegar_call_sites`。
    - **全上下文自包含调用链包（`chains.json`，默认 Top-50，`--deep` 模式 Top-80）**：自动附带每个节点的 `deep_context`（CEGAR 精确调用点、4-hop 污点链、反证/防护详情、元数据命中、控制论修正轨迹）及 Top-2 上游调用者/下游被调者的 16 行紧凑代码片段（`snippet_excerpt`），让人工或下游模型无需反复跳转文件即可直接核验漏洞。
13. **原生多核 Rust + `tree-sitter` 真实 AST 解析引擎、类型/接口多态解析与多维污点链（`rust_core/src/ast_engine.rs` + `hnuhound/symbol_table.py`，`v2.0.0`）**：
    - **六语言官方 `tree-sitter` 语法静态内嵌（Python 端依然 0 第三方依赖）**：在可选 Rust/Rayon 加速内核中静态编译 `tree-sitter-java`、`tree-sitter-c`、`tree-sitter-cpp`、`tree-sitter-javascript`、`tree-sitter-typescript`、`tree-sitter-php` 六套官方语法，通过线程局部解析器池在多核并行执行真实 AST 函数/类/匿名类/Lambda/路由切窗、注释与 C++ 原始字符串（`R"(...)"`）噪声精准屏蔽、AST 调用表达式提取与常量实参判定；未编译 DLL 或设置 `HNUHOUND_DISABLE_RUST=1` 时透明回退至纯 Python 零依赖模式。
    - **10 万文件规模无截断 + OpenHarmony/Android CRTP IPC 继承解析**：单遍全仓索引高达 `100,000` 文件的类继承/接口实现图（自动解包 `IRemoteStub<T>` / `IRemoteProxy<T>` / `BnInterface<T>` / `BpInterface<T>` 与智能指针/泛型字段）及全仓方法签名表。
    - **类型感知调用图（含 ProGuard/R8 短混淆名 `a()`/`b()` 解析）**：调用图建边基于 AST 调用节点与接收者类型/继承树解析具体实现类（自动排除 `*Proxy` 并免疫注释/字符串中的伪调用），在接收者类型明确时可安全穿透 1~3 字符混淆方法名建边。
    - **4-hop 反向污点链 + 跨方法成员字段流 + 返回值辅助传播**：不仅穿透中间无风险胶水函数与结构体字段传递，还自动追踪**同对象成员字段跨生命周期中转**（如 `onCreate` 写 `this.mUrl` → `initWebView` 读 `mUrl` 进 `loadUrl`）与**返回值辅助函数污点传递**，并完整导出至 `chains.json` 的 `deep_context`（`cegar_taint_chains` & `field_taint_flow`）。
14. **IR/SSA v3 跨过程污点求解、二轮 EIG 闭环与四项高阶结构数学机制（`hnuhound/ir_ssa/` + `geometry_tensor.py` + `disproof.py` + `cybernetics.py`，`v2.11.0`–`v2.15.0`）**：
    - **IR/SSA v3 + IntentFlagFact 位域格 + 二轮 Shannon EIG 闭环**：支持闭包降级、高阶回调摘要、CHA/RTA 多态分派、Android Intent 组件锁定与 `PendingIntent`/`FLAG_GRANT_*` 位域掩码格，以及 5 类外部库摘要（`sink`/`sanitizer`/`validator`/`numeric_coercion`/`passthrough`）的自动推导与二轮闭环重求解（`--no-auto-eig` 可关）。
    - **源-汇有效数值秩（Joint Restriction Rank）与 Stackelberg 联动**：在分片级源-汇依赖矩阵上用纯 Python 确定性 Jacobi Gram-SVD 计算谱熵有效秩 $r_{\text{eff}}(M^{(s)})$ 与主导源谱能量回传，以有界调制因子 $\alpha_{\text{rank}}(s) \in [0.70, 1.45]$ 压缩单源扇出冗余配额、向多独立源高秩攻击面倾斜防御预算。
    - **近图 vs 远图双图截断能量差（Two-Graph Energy Gap）**：在截断对数几率场 $s_H(v) = \operatorname{clip}(\operatorname{logit} P(v), -H, H)$ 上以 $O(|V|+|E|)$ 精确比较同文件/同簇近图与跨过程调用/SSA 远图的 Dirichlet 能量及反事实偏移响应差 $g_{\text{2G}}(v)$，直接作为 `recommend_next_probes` 的 EIG 触发器。
    - **极小可信核验内核（Trusted Comparator Kernel，`comparator_kernel.py`）**：将 Rust/Python 求解器输出与 Round-1 自动摘要提案严格视为不可信数据，通过封闭世界模式闸门与独立见证链核验，隔离非法/无见证/矛盾提案并标注 `comparator_provenance`（`deterministic_ssa` / `auto_eig_round2`）。
    - **局部-全局契约障碍（离散层上同调 $H^1$ / $\Sha$ 思想）**：在 4 域（`auth`/`path`/`escape`/`bounds`）安全契约离散层上执行边界固定拉普拉斯松弛，捕捉调用方局部做了错域校验或跨分片边界缺失守卫的不可消除 $H^1$ 障碍并施加有界正向 LLR（$\le 0.32$）。
15. **三轴法定人数、攻击面收敛与确定性分诊验证闭环（`hnuhound/security_audit_v216.py`，`v2.16.0`）**：
    - **Deterministic 3-Axis Quorum Gate（与 Log-Odds + BSD 双图能量差正交互补）**：在连续对数几率后验与双图能量差探针之上，按 `Reachability` × `Impact/Sink` × `Missing Defenses` 三条独立轴做离散置信分级（`HIGH` 3/3、`MEDIUM` 2/3、`LOW` $\le 1/3$）；仅对非 `VIOLATED` 单轴噪声节点施加有界衰减（`-0.45 LLR`），不覆盖确定性 K3 判决。
    - **早期可达性（Pre-Auth 解析暴露）与配置交互冲突检测**：自动标记未鉴权/外部可达入口上的复杂解析器暴露面，并扫描 `AndroidManifest.xml`、`network_security_config*.xml`、`SecurityConfig*.java`、`sshd_config` 等配置中的 fail-open 冲突组合（如 `android_exported_grant_uri_no_perm`）。
    - **冷路径循环偏移 / 溢出分支不变量检测**：针对固件与 C/C++ 分片拷贝循环，检测 `if (total > MAX)` 分支内的反向余量相减（`total - MAX`）及按累计总量推进指针（`dst += total` 对比单次 `memcpy` 长度），触发确定性 K3 `VIOLATED`（`cold_path_loop_overflow`）。
    - **自动化变体扩展（Automated Variant Expansion）**：以 `VIOLATED` / `confirmed_tp` 节点为种子，通过信号集与 API 指纹 Jaccard 相似度在 `UNPROVEN` 节点中自动挖掘同构兄弟函数。
    - **可编辑威胁模型、外部 SARIF 2.1.0 确定性分诊与补丁反事实二阶段验证**：支持 `--init-threat-model` / `--threat-model`（`Public`/`Gated`/`Private` 信任边界校准）、`--triage-sarif`（输出 `sarif_triage.json`，遵循“缺失内部运行时上下文不作为压制证据”）与 `--verify-patch-against`（输出 `patch_verification.json`，判定 `PASS` / `INCOMPLETE_FIX` / `REGRESSION_INTRODUCED`）。

## 真实 CVE 反事实命中与开源仓库实测（`v2.16.0`）

| 开源仓库 / 真实漏洞 | `v2.15.0` 命中排名与状态 | 补丁后反事实验证 / 源码人工核验结论 |
| :--- | :--- | :--- |
| **Jadx ZipSlip**（修复前 vs `a74bb07d`） | **Top-1** `[VIOLATED]`（87.96 分，`JadxZipSecurity.isValidEntryName`） | 官方补丁后自动降出 Top-30（100% 反事实消退） |
| **AWS DJL CVE-2025-0851**（修复前 vs `7415cc5f7`） | **Top-3** `ZipUtils.unzip`（92.07 分）& **Top-4** `TarUtils.untar`（91.79 分） | 官方补丁后两者均降出 Top-30；Round-2 发现通过 Comparator 核验 |
| **NewPipe**（`5e7ad6ffd`） | **Top-1** `[VIOLATED]`（97.43 分，`StateSaver.tryToRestore`） | 源码核实：`ObjectInputStream.readObject()` 无白名单反序列化 `SavedState` 路径 |
| **Amaze File Manager**（`7b2a38bf9`） | **Top-2** `DbViewerFragment.onCreateView` & **Top-5** `CompressedHelper.isEntryPathValid` | 源码核实：SQL `rawQuery` 直接拼接 `tableName`；ZipSlip 校验仅查前缀 `startsWith("../")` 可绕过 |
| **Apktool**（`e5c88ece`） | **Top-1** `[VIOLATED]`（91.65 分，`FileDirectory.getFileOutputLocal`） | 全库唯一 `[VIOLATED]` 精准锁定路径穿越写文件面（已收紧纯 `newDocument()` DOM 构造误报）；3-Axis Quorum 额外衰减 2 个单轴噪声节点 |

> `v2.16.0` 实测亮点：5 大真实开源仓库 `VIOLATED` 计数零回归；3-Axis Quorum 在 Amaze/Apktool/DJL/Jadx/NewPipe 分别降噪 `12 / 2 / 26 / 2 / 5` 个单轴节点；配置交互检测在 Amaze 与 NewPipe 均自动捕获 `AndroidManifest.xml` 的 `android_exported_grant_uri_no_perm` 高危冲突；变体扩展在 Jadx 上从 `AndroidGradleGenerator` 自动挖掘出同构兄弟类 `SimpleJavaGradleGenerator.saveSettingsGradle`（相似度 `0.82`），在 Amaze 上挖掘 `24` 个结构变体。

## 单文件、多文件与多源根模式

`--sources` 同时支持**单个源码文件**、**整个源码目录**以及**多个源根目录**（如主工程 + 多插件目录），并自动发现嵌套多模块下的 `AndroidManifest.xml` 与任意路径深度的第三方 SDK 排除：

```bash
# 多文件目录全语言扫描
python -m hnuhound --sources /path/to/repo --out-dir ./preprocess_out

# 多源根联合扫描（主业务 + 插件仓，自动合并跨插件重复 vendored 符号）
python -m hnuhound --sources /path/to/app_src /path/to/plugins_src --languages java --out-dir ./preprocess_out

# 单文件直接预处理（自动识别语言与所在目录 Git 历史）
python -m hnuhound --sources /path/to/zip_file.cpp --out-dir ./preprocess_out

# 可选展示排序：报告同时展示 Score(P) 存在概率、Impact 潜在危害、Risk 期望风险三列，可按需切排序基准
python -m hnuhound --sources /path/to/repo --sort-by score --out-dir ./preprocess_out   # 默认：按最可能出洞排序
python -m hnuhound --sources /path/to/repo --sort-by risk --out-dir ./preprocess_out    # 按期望风险 P^0.6 * Impact^0.4 排序
python -m hnuhound --sources /path/to/repo --sort-by impact --out-dir ./preprocess_out  # 按潜在危害等级排序
```

## 支持语言与过滤特性

- **Java / Kotlin & Android**：支持内部类与匿名回调类精准归属（`Outer$Inner` / `Outer$WebViewClient`）、行内类型注解（`@Nullable`）与多行注解解析（`@JavascriptInterface` / Spring `@GetMapping`/`@PreAuthorize`）；支持**跨方法 `addJavascriptInterface` 封装追踪**（1~2 跳包装类间接注册自动发现桥类并连通调用图）与**跨组件 `SharedPreferences`/MMKV 共享 Key 写→读状态流关联**；剥离日历/定位/相机/`onPermissionRequest` 等 Android 运行时权限噪音，仅保留真实业务/IPC 授权校验进入 `access_control_gate` 与 RoleCast；自动过滤与降权空实现 JS 桥、FastJSON `TypeReference`/具体 Bean `.class`、常量与 `Class<?>` 非字符串反射、默认 `false` 静态特性开关门禁、非导出 `Serializable`-only、`FLAG_DEBUGGABLE` 门控、`LocalBroadcastManager` 与未导出不可达组件；未提供 `AndroidManifest.xml` 时在报告顶部显式提示，支持 `--reachable-only` 严格门禁过滤。
- **C / C++**：支持 K&R/Allman/模板类方法切窗、IPC/Parcel、内存/并发、驱动 I/O 与 JNI 桥接。
- **JavaScript / TypeScript / ArkTS & React Native Bundle**：支持函数声明、箭头函数、类方法、Express/Koa/Fastify 路由处理器、顶层脚本兜底，以及**最大 25 MB 的 RN / Metro / Webpack 压缩 JS Bundle（`.bundle` / `.jsbundle` / `*.bundle.js`）专项解析**（自动提取 `NativeModules`/`TurboModuleRegistry` 原生桥接、新功能 API 端点与客户端签名/鉴权点，设备缓存纯 bundle 目录无需手传参数即可自动识别）。
- **PHP**：同时支持 OOP 类/魔术方法与过程式顶层脚本（`<top-level>`），默认跳过 `vendor`。
- **面向动态测试的业务攻击面测绘（`api_surface.json`，`v2.2.0`）**：自动从 Java（Retrofit/Spring/OkHttp）与 RN JS Bundle 中提取全部客户端→服务端 API 路径、敏感对象 ID、客户端签名/硬编码密钥与可篡改字段，按 **IDOR 越权 / 状态机迁移 / 接口签名鉴权 / 设备共享权限边界** 四类归档并输出动态测试提示，直接接力双账号/抓包/乱序并发验证。

## 快速开始

纯 Python 标准库（Python 3.10+），无需安装第三方依赖：

```bash
# 全语言混合扫描（Java + C/C++ + JS/TS + PHP）
python -m hnuhound --sources /path/to/src --out-dir ./preprocess_out

# 仅扫描 JS/TS 与 PHP
python -m hnuhound --sources /path/to/web_src --languages js,php --top-k 200 --out-dir ./preprocess_out

# 仅扫描 Java/Android 并按业务包前缀收敛（或用 --app-package-only + --reachable-only 做严格入口门禁过滤）
python -m hnuhound --sources /path/to/java_src --languages java --include-packages com.example.app --out-dir ./preprocess_out
python -m hnuhound --sources /path/to/java_src --languages java --manifest /path/to/AndroidManifest.xml --app-package-only --reachable-only --out-dir ./preprocess_out

# 仅扫描 C/C++，同时提取 PrimeVul 风格洁净配对数据集并运行时间切分 Pairwise LTR
python -m hnuhound --sources /path/to/cpp_src --languages cpp --build-paired-dataset --out-dir ./preprocess_out

# 基于审查反馈进行误报簇压制与全仓同源变体挖掘（feedback.json 格式：{"tp": [...], "fp": [...]}）
python -m hnuhound --sources /path/to/cpp_src --languages cpp --feedback ./feedback.json --out-dir ./preprocess_out

# 多轮迭代审计：排除已挖过的洞（支持符号名、node_id、file:line、簇ID、通配符，或直接传 txt / json / 上轮 nodes.json）
python -m hnuhound --sources /path/to/cpp_src --exclude-nodes "ZipFile::UnzipWithInflated,src/zip_file.cpp:553" --out-dir ./round2_out
python -m hnuhound --sources /path/to/cpp_src --exclude-file ./audited.txt --out-dir ./round2_out

# 强组合：用已挖出的 TP 驱动全仓同源变体提权，并自动把已确认的 TP/FP 从新榜单隐藏，让新变体直接登顶
python -m hnuhound --sources /path/to/cpp_src --feedback ./feedback.json --exclude-feedback --out-dir ./round2_out

# 控制论多轮闭环：接入运行时观测（JSONL / LCOV .info / ASan 堆栈），持久化信念状态并动态重排
python -m hnuhound --sources /path/to/cpp_src --runtime-trace ./trace_r1.jsonl ./coverage.info --state ./audit_state.json --out-dir ./round2_out

# 按需调整 Mini-CEGAR 精化轮次与每轮探针数（默认 3 轮 × 60 探针，设为 0 可关闭）
python -m hnuhound --sources /path/to/cpp_src --cegar-rounds 3 --cegar-probes 60 --out-dir ./preprocess_out

# 精度与信息量优先深度预设（自动提升至 >=6 轮 × 80 探针、Top-80 增强 chains.json、140 行 2-hop IB 切片、Top-300 节点）
python -m hnuhound --sources /path/to/cpp_src --deep --out-dir ./deep_out

# v2.16.0：初始化/应用可编辑威胁模型、对外部 SARIF 2.1.0 做确定性分诊、对补丁前后做反事实二阶段验证
python -m hnuhound --sources /path/to/repo --init-threat-model ./threat_model.json --out-dir ./preprocess_out
python -m hnuhound --sources /path/to/repo --threat-model ./threat_model.json --triage-sarif ./external.sarif --out-dir ./preprocess_out
python -m hnuhound --sources /path/to/repo_patched --verify-patch-against ./baseline/nodes.json --out-dir ./verify_out

# （可选，推荐）一键编译启用多核 Rust + Tree-sitter AST 原生内核（静态内嵌 Java/C/C++/JS/TS/PHP 语法，通过标准库 ctypes 加载，无需 pip 安装任何依赖；未编译时自动回退纯 Python）
python -m hnuhound.rust_bridge --build
```

也可本地可编辑安装后直接使用 `hnuhound` 命令：

```bash
pip install -e .
hnuhound --sources /path/to/src --out-dir ./preprocess_out
```

## 输出产物

运行后在 `--out-dir` 生成：
- `summary.json`：扫描统计、经验贝叶斯先验、$K_3$ 分布、IRIS 挖掘私有校验词表、Forman-Ricci/$H_1$ 几何拓扑摘要、三阶张量 CP-ALS 异常单元、文件级风险排名与 Stackelberg 均衡预算分配。
- `nodes.json`：经 Stackelberg→CELF 闭环次模优选后的节点列表，每个节点均含严格 `[0, 100]` 后验风险分、`llr_breakdown`、`causal_analysis`、`logic_verdict`、`shapley_attribution`、`geometry` 与带 2-hop 反向数据依赖的压缩代码切片。
- `chains.json`：Top-50（`--deep` 模式 Top-80）高危节点的全上下文自底向上调用链包（含上游调用者与下游高危被调者的 `snippet_excerpt`、CEGAR 跨文件调用点 `deep_context`、耦合伴侣文件与几何信息），便于直接喂给人工或下游大模型深审。
- `clusters.json`：基于代码结构骨架 3-gram Shingle 去重后的根因聚类列表（含簇大小、最高分代表节点与成员相似度），显著压缩重复 Stub/Proxy 噪音。
- `paired_dataset.jsonl`（启用 `--build-paired-dataset` 时生成）：PrimeVul 风格按时间排序、已去重的洁净 `(Pre-Fix, Post-Fix)` 反事实配对样本集。
- `learned_priors.json`（启用 `--mine-git-features` 时生成）：反事实 Git 修复特征挖掘结果与经验 LLR 先验表。
- `fp_diagnosis.json`（启用 `--diagnose-fp` 或 `--feedback` 含 `fp` 标注时生成）：Top-40 精确率/误报风险健康体检与监督式误报根因归因报告。
- `next_probes.json`：按期望信息增益（EIG）排序的 Top-20 主动动态探测目标清单（指导下一轮 Hook / Fuzz / 覆盖验证）。
- `api_surface.json`（发现 HTTP API、RN `NativeModules` 或客户端签名点时生成）：按 **IDOR 越权 / 状态机 / 签名鉴权 / 设备共享 ACL** 四类归档的客户端→服务端业务攻击面清单，直接用于双账号/抓包/乱序动态验证。
- `cybernetic_state.json`（或 `--state` 指定路径）：跨轮次持久化的卡尔曼节点信念状态 $(\hat{\theta}_i, \sigma_i^2)$。
- `sarif_triage.json`（启用 `--triage-sarif` 时生成）：外部 SARIF 2.1.0 告警的确定性三态分诊结果（`confirmed` / `not_actionable` / `needs_review`）与证据链。
- `patch_verification.json`（启用 `--verify-patch-against` 时生成）：补丁前后节点反事实对比结论（`PASS` / `INCOMPLETE_FIX` / `REGRESSION_INTRODUCED`）与残余/新增违背列表。
- `report.md`：包含分片博弈配额表、根因聚类表、反证与误报分析段、控制论主动探测表、Pairwise LTR 评估摘要、文件级风险表与 Top 节点可解释归因表（**同表并行展示 `Score(P)` 存在概率与运行时修正 $\Delta$、`Impact` 潜在危害及 `Risk` 期望风险**）的 Markdown 汇总报告。

## 运行测试

```bash
python -m unittest discover -s tests -v
```
