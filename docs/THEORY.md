# Hnuhound 数学理论基础（Six-Pillar Formal Foundations）

Hnuhound 的静态代码预处理排序与切片引擎（`hnuhound/math_theory.py`）完全基于 Python 标准库实现（零第三方依赖），将六门基础学科的经典论文算法直接落到了静态代码预处理的六个核心环节：

| 学科 | 经典论文与理论 | 解决的工程痛点 | 代码实现 |
| :--- | :--- | :--- | :--- |
| **信息论** | Li & Pan (2016) *Structural Information and Dynamical Complexity of Networks*；Shannon (1948)；Tishby, Pereira & Bialek (1999) *The Information Bottleneck Method* | 跨模块隐式耦合发现、罕见风险原语提权、超长函数压缩时避免丢失上游变量定义 | `delta_2d_structural_entropy`、`compute_structural_entropy_couplings`、`extract_backward_dependency_lines` |
| **概率论** | Pearl (1988) *Probabilistic Reasoning in Intelligent Systems*；Robbins (1956) / Efron & Morris (1975) *Empirical Bayes* | 简单线性加权导致分数失真、小样本文件（如 3 个函数）兄弟校验比例方差过大 | `noisy_or_probability`、`estimate_empirical_bayes_guard_prior`、`empirical_bayes_guard_inconsistency` |
| **测度论** | Nemhauser, Wolsey & Fisher (1978) *Monotone Submodular Maximization*；Leskovec et al. (2007) *CELF*；Radon-Nikodym 导数 | Top-K 结果被单个大文件或单一信号淹没、难以量化不同分片单位代码质量的风险集中度 | `celf_submodular_select`、`compute_radon_nikodym_density` |
| **因果论** | Pearl (2009) *Causality*；Halpern & Pearl (2005) *Actual Causality*；Arzt et al. (PLDI 2014) *FlowDroid*（字段敏感污点流） | 仅凭“命中危险函数名”导致常量参数/已消毒路径误报过高；C++ 结构体字段流丢失 | `analyze_intra_procedural_causality`（字段敏感 SCM + 反事实 ACE） |
| **博弈论** | Shapley (1953) *A Value for n-Person Games*；Tambe (2011) *Security and Game Theory*（Strong Stackelberg Equilibrium） | 节点排序分不可解释、多模块审计配额缺乏最优攻防资源分配依据 | `exact_noisy_or_shapley`（$O(|S|^2)$ 精确解）、`solve_stackelberg_allocation` |
| **逻辑学** | Hoare (1969) *An Axiomatic Basis for Computer Programming*；Kleene (1952) 三值逻辑 $K_3$；Engler et al. (2001) *Bugs as Deviant Behavior*；Son, McKinley & Shmatikov (OOPSLA 2011) *RoleCast*；Pradel & Sen (OOPSLA 2018) *DeepBugs* | 缺乏显式安全前置条件、难以捕捉“权限缺失 / Fail-Open / 量词名实不符”等访问控制与逻辑缺陷 | `evaluate_hoare_k3_logic`（全信号 $K_3$ + 量词/Fail-Open 规则）、`analyze_rolecast_consistency` |
| **计算机科学与软件安全** | McCabe (1976)；Halstead (1977)；Yamaguchi et al. (2014) *CPG*；Reps et al. (1995) *IFDS*；Nagappan & Ball (2005)；Li et al. (ICLR 2025, *IRIS*)；Wang et al. (NeurIPS 2024, *LLMDFA*)；*RepoAudit* (ICML 2025) | 单靠正则漏掉循环无上限增长、整数溢出分配、私有校验词表缺失与跨函数调用链上下文断裂 | `compute_mccabe_complexity`、`compute_halstead_metrics`、`analyze_cpg_structural_patterns`、`enrich_interprocedural_callgraph`、`mine_repo_private_guards`、`build_call_chain_bundles` |
| **离散微分几何、代数拓扑与张量数学** | Sreejith, Jost, Saucan & Samal (2016) / Samal et al. (2018) *Forman-Ricci Curvature*；Tarjan (1972) / 离散 Hodge $H_1$ 环；Kolda & Bader (2009, *SIAM Review*) *CP-ALS 3rd-Order Tensor* | 仅看局部度难以识别跨模块几何咽喉点、互相递归/回调死锁环与高阶三维交互异常 | `compute_forman_ricci_curvature`、`find_h1_call_cycles`、`cp_als_3d_decompose`、`compute_cp_tensor_anomalies` |

---

## 1. 信息论（Information Theory）

### 1.1 二维结构熵跨分片耦合（Li & Pan, 2016）
在跨语言（Java `import`、C/C++ `#include`、JS/TS `import/require`、PHP `use/include/require`）依赖图上，对任意相邻分片 $A, B$ 计算合并带来的二维结构熵变化量：

$$\Delta H^{2D}(A, B) = \frac{(V_{AB} - g_{AB})\log_2 V_{AB} - (V_A - g_A)\log_2 V_A - (V_B - g_B)\log_2 V_B - 2 w_{AB} \log_2 V_{\text{total}}}{V_{\text{total}}}$$

当 $\Delta H^{2D}(A, B) < 0$ 时，合并两分片严格降低随机游走编码长度，表明两者存在强结构耦合，工具将其输出在 `coupled_shards` 中以便跨模块组合审查。

### 1.2 信息瓶颈（IB）一跳反向数据依赖切片压缩（Tishby et al., 1999）
压缩超长方法时，除保留函数签名、控制流与高危汇点行外，提取汇点行引用的变量集合 $Y_{\text{sink}}$，反向保留函数前文对这些变量的赋值/消毒定义行，保留高互信息行 $I(X_{\text{line}}; Y_{\text{sink}})$ 并折叠低信息量日志与注释。

---

## 2. 概率论（Probability Theory）

### 2.1 Noisy-OR 先验与带基率截距的统一贝叶斯对数几率（Log-Odds）校准（Pearl, 1988）
对节点激活的特征集合 $S$，先以独立因果致障模型计算 Noisy-OR 先验概率：

$$P_0(\text{risk} \mid S) = 1 - \prod_{i \in S} (1 - p_i) \in (0, 1)$$

随后转入对数几率（Log-Odds）空间 $\ell_0 = \ln\frac{P_0}{1 - P_0} + \beta_{\text{base}}$（默认基率截距 $\beta_{\text{base}} = -1.65$，反映真实仓库低缺陷基率），将 Hoare $K_3$、因果 ACE、复杂度、Shannon Surprisal、经验贝叶斯 Guard 异常、RoleCast 缺鉴权异常、4 跳双向调用图可达性、Forman-Ricci 几何咽喉、三阶张量残差、Git 变动与反事实学习先验统一作为有界对数似然比（LLR）做贝叶斯更新：

$$\ell_{\text{post}} = \ell_0 + \sum_{k} \text{LLR}_k, \qquad P_{\text{post}} = \sigma(\ell_{\text{post}}) \in (0, 1), \qquad \text{Score} = 100 \cdot P_{\text{post}} \in (0, 100)$$

彻底消除不同语言原始权重重复计分，拉开背景普通待审节点与高危违背节点的清晰梯度。

### 2.2 经验贝叶斯 Beta-Binomial 收缩（Robbins, 1956; Efron & Morris, 1975）
先用矩估计法从全仓多方法文件中估计全局 Guard 比例先验 $\text{Beta}(\alpha_0, \beta_0)$，再对单个文件（$g_f$ 个有校验、$n_f$ 个方法）计算后验校验率与遗漏惊异度：

$$\hat{p}_{\text{guard}}(f) = \frac{g_f + \alpha_0}{n_f + \alpha_0 + \beta_0}, \qquad I_{\text{EB}} = -\log_2\bigl(\max(0.05, 1 - \hat{p}_{\text{guard}}(f))\bigr)$$

---

## 3. 测度论（Measure Theory）

### 3.1 单调次模最大化与 CELF 加速（Nemhauser-Wolsey-Fisher 1978; Leskovec et al. 2007）
Top-$K$ 选择建模为凹覆盖测度最大化问题：

$$F(A) = \sum_{v \in A} \frac{w(v)}{1 + 0.35 \cdot c_{\text{file}}(v \mid A)} + \lambda_{\text{shard}}\sum_s \sqrt{\sum_{v \in A \cap s} w(v)} + \lambda_{\text{file}}\sum_f \sqrt{\sum_{v \in A \cap f} w(v)} + \lambda_{\text{sig}}\sum_\sigma \sqrt{\sum_{v \in A, \sigma \in \text{sig}(v)} w(v)}$$

由于 $\sqrt{\cdot}$ 单调递增且凹，$F(A)$ 满足次模性（边际收益递减），通过惰性优先队列（CELF）求解可保证 $(1 - 1/e) \approx 63.2\%$ 的理论近似下界，同时避免单个大文件霸占榜单。

### 3.2 Radon-Nikodym 风险密度比与文件级凹衰减加权排名
- **分片风险密度**：以风险测度 $\nu$ 对代码体量测度 $\mu$ 的 Radon-Nikodym 导数 $\rho(s) = \frac{d\nu}{d\mu}(s) = \frac{\nu(s)/\nu(V)}{\mu(s)/\mu(V)}$ 度量每个分片的单位代码风险浓度。
- **Stackelberg → CELF 闭环**：将 Stackelberg 均衡覆盖率 $x_s^*$ 注入 CELF 分片权重 $\lambda_{\text{shard}}(s) = \lambda_{\text{shard}} \cdot (0.5 + x_s^*)$，实现博弈预算分配驱动次模选点。
- **文件级凹加权聚合**：用几何衰减 Top-5 尾和与渐近 `VIOLATED` 提权计算单文件风险分（避免简单求和 `Σ s(v)` 导致的巨型样板文件偏差），同步输出阻尼 Top-5 Noisy-OR 文件风险概率 $P_{\text{file}}(f)$。

---

## 4. 因果论（Causal Inference）

### 4.1 过程内结构因果模型（SCM）与反事实平均因果效应（Pearl, 2009; Halpern & Pearl, 2005）
在每个函数内部构建轻量级两跳因果数据流图 $X \text{ (外部输入/参数)} \to G \text{ (校验/消毒中介)} \to Y \text{ (汇点参数)}$，估算反事实效应：

$$\text{ACE}(v) = P(Y = 1 \mid do(X = \text{untrusted}), G_{\text{obs}}) - P(Y = 1 \mid do(X = \text{const}), G_{\text{obs}})$$

- 若汇点参数全部为静态常量（`constant_sink_only = true`），大幅衰减得分；
- 若中介校验 $G$ 阻断了 $X \to Y$ 路径（`mediator_blocked = true`），抑制误报；
- 若外部输入无阻断流入汇点，显著提权。

---

## 5. 博弈论（Game Theory）

### 5.1 Noisy-OR 合作博弈的 $O(|S|^2)$ 精确 Shapley 值归因（Shapley, 1953）
令 $q_j = 1 - p_j$，对特征联盟 $v(T) = 1 - \prod_{j \in T} q_j$，特征 $i$ 的边际贡献为 $p_i \prod_{j \in T} q_j$，因此其**精确闭式 Shapley 值**为：

$$\phi_i(v) = p_i \sum_{k=0}^{m-1} \frac{k!(m-1-k)!}{m!}\, e_k(\{q_j : j \neq i\})$$

其中 $e_k$ 为 $k$ 阶初等对称多项式，通过动态规划与多项式除法在 $O(m^2)$ 内精确求出，并严格满足效率公理 $\sum_{i \in S} \phi_i(v) = v(S)$。

### 5.2 Stackelberg 安全博弈均衡审计预算分配（Tambe, 2011; Conitzer & Sandholm, 2006）
将各分片建模为防御者-攻击者 Stackelberg 安全博弈的目标集：防御者选择审查覆盖率 $x_t \in [0, 1]$（$\sum_t x_t \le B$），最小化攻击者的最大期望收益：

$$\min_{x} \max_{t \in \mathcal{T}} \bigl[(1 - x_t) R_a(t) - x_t C_a(t)\bigr]$$

通过精确注水二分（Water-Filling）求出强 Stackelberg 均衡解 $x_t^*$，输出每个分片的推荐审查配额（`recommended_slots`）。

---

## 6. 逻辑学（Formal Logic）

### 6.1 Hoare 安全前置条件、Kleene 三值逻辑 $K_3$ 与量词/访问控制推理（Hoare 1969; Kleene 1952; Son et al. OOPSLA 2011; Pradel & Sen OOPSLA 2018）
- **全信号 Hoare 前置条件表**：覆盖全部 26 类信号（含 RAII 锁、内存判空、边界检查、路径规范化、参数化 SQL、Origin 校验等），将安全样板精准折叠为 `SATISFIED`，大幅削减人工待审面。
- **全称 vs 存在量词名实不符检测（$\forall$ vs $\exists$）**：当函数名声明全称语义（如 `*ForAll*`/`*AllPermissions*`），但循环体内命中首个元素即 `return true`（实际实现存在量词 $\exists$）时，直接判定为 `VIOLATED`。
- **RoleCast 角色上下文一致性与 Fail-Open 检测（Son, McKinley & Shmatikov, OOPSLA 2011）**：
  - 检出权限失败分支却 `return true` 的 Fail-Open 模式，以及版本号/兼容垫片放宽特权闸门的反模式；
  - 按服务/控制器角色分组，结合经验贝叶斯收缩发现“同角色多数方法校验权限、个别方法遗漏校验”的访问控制异常。

### 6.2 可选 `tree-sitter` AST 后端（`hnuhound/ast_backend.py`）
运行时自动探测是否安装了 `tree_sitter` 与对应语言语法包；若已安装则优先采用精确 AST 函数边界，否则零开销透明回退至零依赖括号匹配切窗器。

---

## 7. 计算机科学与软件安全（CS & Software Security）

### 7.1 McCabe 圈复杂度与 Halstead 软件科学（McCabe, 1976; Halstead, 1977）
- **圈复杂度**：$V(G) = 1 + \#\text{决策谓词}$，联合最大花括号嵌套深度度量控制流复杂性。
- **Halstead 指标**：统计运算符与操作数的词表 $(n_1, n_2)$ 与长度 $(N_1, N_2)$，计算程序体积 $V = N\log_2(n_1+n_2)$、难度 $D$ 与经典估算缺陷先验 $B = V / 3000$。

### 7.2 类 CPG 结构模式与拓扑消歧双向调用图（Yamaguchi et al., 2014; Reps et al., 1995）
- **循环无上限资源增长（CWE-400/770）**：检出 `while/for` 循环体内包含 `inflate`/`write`/`push_back`/`realloc`/`read` 且缺乏输出上限守卫的结构模式。
- **分配/拷贝前整数算术（CWE-190）**：检出乘法/位移/加法表达式直接进入 `malloc`/`calloc`/`memcpy`/`resize`/`new[]` 的模式。
- **拓扑消歧双向调用图**：按“同文件 > 同分片 > 2D 熵耦合分片 > 全局唯一符号”消歧减少同名伪边；**正向**从暴露入口做 2 跳 BFS 标记下游 `entry_reachable`，**反向**把高危 callee 风险传给 caller，并对无入口可达的孤立工具函数轻度衰减。
- **先检后用（Check-Before-Use）行序支配**：Hoare $K_3$ 验证安全前置条件时检查校验行号是否位于汇点行号之前，防止“先用后检”被误判为 `SATISFIED`。

### 7.3 相对代码变动与缺陷修复密度（Nagappan & Ball, 2005; Shin et al., 2011）
当目标路径位于 Git 仓库中时，在严格限时（默认 2.5s、`git log -n800`）内统计每个文件的历史提交次数与修复提交密度，赋予平滑对数先验加成（可通过 `--no-git-churn` 关闭）。

### 7.4 IRIS 私有校验挖掘、LLMDFA 调用链包与反事实 Git 修复特征挖掘（`hnuhound/feature_miner.py`）
- **私有 Guard 自动挖掘（IRIS, ICLR 2025）**：自动扫描 `if (!CustomCheck(...)) { return false/ERR; }` 高频失败即拒模式，零硬编码发现当前仓库私有校验函数。
- **调用链上下文包（`chains.json`, LLMDFA 2024 / RepoAudit 2025）**：为 Top-30 节点打包 1-hop 上游调用者摘要、1-hop 下游高危被调者摘要、耦合分片伴侣文件、几何曲率与压缩切片。
- **反事实 Git 修复差分特征挖掘（`--mine-git-features`, VCCFinder CCS 2015; Arp et al. USENIX Security 2022）**：
  - 仅在抽象结构不变量空间（剥离业务变量名，避免伪相关性）对比历史缺陷修复提交的 `-`（修复前）与 `+`（修复后）代码块；
  - 计算各缺失不变量的方向不对称度、经验 LLR、点互信息（PMI）与信息增益（IG），导出 `learned_priors.json` 并反哺贝叶斯 Log-Odds 自校准；同时提供 `attribute_positive_nodes()` 支持对已知正样本做全仓微特征归因。

---

## 8. 离散微分几何、代数拓扑与三阶张量数学（`hnuhound/geometry_tensor.py`）

### 8.1 增强 Forman-Ricci 图曲率（Sreejith et al., 2016; Samal et al., 2018）
对无向化调用图每条边 $e=(u,v)$ 计算增强 Forman-Ricci 曲率：

$$F^{\#}(e) = 4 - \deg(u) - \deg(v) + 3\cdot\#\triangle(e), \qquad F^{\#}(v) = \frac{1}{\deg(v)}\sum_{e \ni v} F^{\#}(e)$$

强负曲率且度数 $\ge 3$ 的节点即为跨模块**几何咽喉/桥接瓶颈（Choke Point）**，作为高爆炸半径证据注入贝叶斯 Log-Odds。

### 8.2 代数拓扑 $H_1$ 调用环（Tarjan SCC / 离散 Hodge 旋度）
在有向调用图上以迭代 Tarjan 算法 $O(|V|+|E|)$ 提取所有 $|C|\ge 2$ 的强连通分量（非平凡 1-维同调环），识别互相递归与回调环路（重入/死锁/状态机泄漏温床）。

### 8.3 三阶稀疏张量 CP-ALS 重构残差异常（Kolda & Bader, *SIAM Review* 2009）
构造三阶计数张量 $\mathcal{X} \in \mathbb{R}^{|\text{Shards}|\times|\text{Signals}|\times 4}$（状态维：`VIOLATED`、`UNPROVEN_UNBLOCKED`、`UNPROVEN_GUARDED`、`SATISFIED`），以纯 Python 交替最小二乘（CP-ALS）求低秩近似 $\hat{\mathcal{X}} = \sum_{r=1}^R \mathbf{a}_r \circ \mathbf{b}_r \circ \mathbf{c}_r$，高正残差（$Z > 1.5$）的非安全单元格即为偏离全仓低秩流形的高阶三维结构异常。

### 8.4 源-汇依赖矩阵的有效数值秩（Joint Restriction Rank）与 Stackelberg 联动（Roy & Vetterli, 2007）
对每个分片 $s$，由跨过程 IR/SSA 见证链、上游调用者扇出边与过程内 SCM 源-汇通道构造非负依赖矩阵 $M^{(s)} \in \mathbb{R}_{\ge 0}^{|S_s|\times|T_s|}$（排除 `SATISFIED` 与纯常量汇点），在较小维度 $\min(|S_s|,|T_s|)$ 的 Gram 矩阵上用纯 Python 确定性循环 Jacobi 特征分解求精确奇异值 $\{\sigma_k\}$，计算谱熵有效数值秩（Effective Rank）与主导源谱能量回传：

$$p_k = \frac{\sigma_k}{\sum_j \sigma_j}, \qquad r_{\text{eff}}\bigl(M^{(s)}\bigr) = \exp\!\left(-\sum_{k} p_k \ln p_k\right) \in [1, \min(|S_s|,|T_s|)]$$

再以全仓均值 $\bar{r}_{\text{eff}}$ 为基准构造有界结构调制因子 $\alpha_{\text{rank}}(s) = \operatorname{clip}\!\bigl(0.75 + 0.25 \cdot \frac{\ln(1 + r_{\text{eff}}(s))}{\ln(1 + \bar{r}_{\text{eff}})},\; 0.70,\; 1.45\bigr)$ 调制 Stackelberg 攻击者收益 $R_a^{\text{rank}}(s) = R_a(s)\cdot\alpha_{\text{rank}}(s)$：单源扇出导致的秩-1 冗余告警自动压缩配额，多独立源驱动的高秩攻击面自动获得更高防御覆盖率 $x_s^*$ 与审查配额。

### 8.5 局部-全局契约障碍（离散层上同调 $H^1$ / $\Sha$ 思想）
受 Tate–Shafarevich 群 $\Sha$ 刻画“处处局部有解、全局无法拼接”的启发，在调用图上构造 4 维安全契约离散层 $\mathcal{F}(v) \cong \mathbb{R}^4$（对应 `auth`、`path`、`escape`、`bounds` 四域）：对每条有向边 $e=(u\to v)$，计算被调方 $v$ 的未满足需求与调用方 $u$ 供给之间的 1-上链残差 $(\delta x)_e^{(d)} = \max(0, -x_v^{(d)} - \max(0, x_u^{(d)}))$，在固定入口与已证边界后执行层拉普拉斯 $L_{\mathcal{F}} = \delta^\top W \delta$ 阻尼松弛，提取不可消除的调和 $H^1$ 障碍能量 $h^1(v)$。当调用方局部做了“错域校验”或跨分片边界缺失必需域守卫时，对 `UNPROVEN` 节点施加有界正向 LLR（$\le 0.32$），精准浮出跨边界假设错配漏洞。

---

## 9. 漏洞数据工程、配对学习排序与反馈变体挖掘（`hnuhound/data_pipeline.py`）

1. **结构骨架 Shingle 去重与根因聚类（`cluster_root_causes`）**：
   - 将源码片段剥离行号前缀、注释、字符串/数字字面量及非安全关键局部变量名（保留控制流与核心安全 API），生成 3-gram Shingle 集合 $S(u)$，辅以精确结构哈希 $O(1)$ 查重与集合基数上界剪枝 $\frac{\min(|A|,|B|)}{\max(|A|,|B|)} < \tau$，将同信号族的重复样板折叠为单条根因簇并导出 `clusters.json`。
2. **PrimeVul 风格洁净配对数据集构建（Ding et al., ICSE 2025，`build_paired_fix_dataset`）**：
   - 剔除 `promisor=true` 稀疏克隆、合并提交、测试目录改动以及大爆炸半径提交（$>3$ 文件或 $>80$ 改动行），以结构哈希对 `(pre_code, post_code)` 去重并严格按提交时间戳升序排列导出 `paired_dataset.jsonl`，避免传统漏洞数据集的标签噪音与跨切分重复泄漏。
3. **时间切分贝叶斯 MAP Pairwise Learning-to-Rank（`train_pairwise_ltr`）**：
   - 严格使用前 $70\%$ 历史提交训练、后 $30\%$ 未来提交测试（零时间穿越）。
   - 采用计数型特征向量 $x(c)$（避免上下文已有单处校验导致二值特征出现伪平局），优化以领域先验 $w_0$ 为锚点的最大后验（MAP）成对逻辑回归目标：
     $$\max_{w} \sum_{(x^-, x^+) \in \mathcal{D}_{\text{train}}} \ln \sigma\!\left(w^\top (x^- - x^+)\right) - \frac{\lambda}{2}\|w - w_0\|_2^2$$
   - 在未来测试集上计算 Pairwise Win-Rate（$s(x^-) > s(x^+)$）与 Non-Tie Win-Rate。
4. **交互式反馈重排与同源变体挖掘（Kremenek & Engler 2003 Z-Ranking，`apply_feedback_rerank`）**：
   - **高精度误报压制**：仅当节点与已确认 `FP` 同簇或同时满足强代码骨架相似度（$\text{Jaccard} \ge 0.52$）与信号相似度（$\ge 0.50$）时施加负向贝叶斯 LLR，避免误伤无关函数。
   - **跨规模同源变体挖掘**：结合 Jaccard 与 Szymkiewicz–Simpson 重叠度 $|A\cap B|/\min(|A|,|B|)$、IDF 逆频加权信号相似度以及共享 $K_3$ 显式违背，将不同文件、不同函数体量的同源高危变体自动提权并标注 `variant_of`。

---

## 10. 对称反证引擎与误报根因归因（`hnuhound/disproof.py`）

针对静态分析“重证实、轻证伪”导致误报堆积的问题（Sadowski et al., ICSE 2015 Google Tricorder；Muske & Serebrenik, SCAM 2016），引入与正证据完全对称的反证层：

1. **调用方支配防护向下传播（Cousot & Cousot 1977 交集不动点，`propagate_caller_guards`）**：
   - 在调用图上迭代求解每个非入口节点 $v$ 的有效防护集合：
     $$G_{\text{eff}}(v) = G_{\text{own}}(v) \cup \bigcap_{u \in \text{Callers}(v)} G_{\text{eff}}(u)$$
   - 采用全称交集 $\bigcap$ 保证可靠性（Soundness）：只要存在任意一个未校验的调用方，即不传播防护；且绝不衰减自身存在显式 `K3 = VIOLATED` 违背的节点。
2. **多汇点不可行性反证（`compute_infeasibility_disproofs`）**：
   - **全汇点常量调用方反证**：跨 SQL / WebView / 路径 / 命令 / 内存拷贝扫描所有外部调用点，全为编译期常量时施加负向 LLR 并降级误报 `sql_string_concat`。
   - **信任边界反转反证**：客户端 IPC Proxy 节点不再计入服务端暴露入口，并施加 `client_proxy_stub` 负向 LLR。
   - **无源不可达内部函数 & 只读/出向序列化反证**：对无外部入口可达、无外部源的内部私有函数及 `Dump`/`ToString`/`Marshalling` 只读惯用法施加温和衰减。
3. **双向证据账本与误报根因诊断（`attach_evidence_balance` & `diagnose_false_positives`）**：
   - 为每个节点记录 `disproofs` 清单与 `evidence_balance`（`positive_llr` / `negative_llr` / `net_llr`）；对 Top-40 榜单做自动误报风险体检，并对 `--feedback` 标注的 `FP` 自动归类 7 类误报根因，导出 `fp_diagnosis.json`。

---

## 11. 控制论运行时动态闭环与主动探测（`hnuhound/cybernetics.py`）

将静态分析从开环前馈升级为离散时间闭环控制系统（Wiener 1948；Kalman 1960；Lindley 1956）：

1. **标量卡尔曼 / 贝叶斯对数几率滤波**：
   - 每个节点维护潜状态 $\hat{\theta}_i(t) = \text{logit}\,P_i(t)$ 与认知方差 $\sigma_i^2(t)$（`VIOLATED`/`SATISFIED` 初始方差小，`UNPROVEN` 初始方差大；跨轮恢复时加过程噪声 $Q = 0.05$ 防止滤波器僵死）。
   - 收到带观测噪声方差 $R_k$ 的运行时观测 $z_i(t)$（崩溃/Sanitizer、高熵污点入参、恒定常量入参、LCOV 覆盖命中/未命中、运行时校验拦截）后，按卡尔曼增益更新：
     $$K_i(t) = \frac{\sigma_i^2(t-1)}{\sigma_i^2(t-1) + R_k}, \quad \hat{\theta}_i(t) = \hat{\theta}_i(t-1) + K_i(t)\big(z_i(t) - \hat{\theta}_i(t-1)\big), \quad \sigma_i^2(t) = (1 - K_i(t))\,\sigma_i^2(t-1)$$
2. **李雅普诺夫稳定阻尼图扩散**：
   - 对直接观测节点的创新量 $\Delta\theta_i$，按度归一化阻尼 $\gamma_{\text{cg}} / \sqrt{\deg(i)}$ 沿调用图邻接点扩散、按 $\gamma_{\text{cl}}$ 沿同根因簇扩散，确保谱半径严格小于 $1$（稳定收敛不振荡）。
3. **期望信息增益主动探测（`recommend_next_probes` → `next_probes.json`）**：
   $$\text{EIG}(i) = \sigma_i(t) \cdot \frac{\text{Impact}_i}{100} \cdot \Big(0.35 + 0.65 \cdot 4 P_i(t)\big(1 - P_i(t)\big)\Big)$$
   优先把动态测试/插桩/Fuzz 预算投向“潜在危害高 × 决策边界最模糊 × 认知不确定度最大”的节点，驱动下一轮观测采集。
4. **双图截断能量差冲突检测与 EIG 触发器（`detect_two_graph_energy_conflicts`）**：
   - 将节点风险对数几率截断至固定高度 $s_H(v) = \operatorname{clip}(\text{logit}\,P(v), -H, H)$（默认 $H=3.0$），分别在**近图 $G_{\text{local}}$**（同文件兄弟方法 + 同骨架簇）与**远图 $G_{\text{global}}$**（跨函数调用图 + IR/SSA 跨过程链）上以 $O(|V|+|E|)$ 精确计算局部/全局 Dirichlet 能量 $e_{\text{local}}(v), e_{\text{global}}(v)$ 及单位反事实偏移响应 $\Delta e_{\text{local}}(v), \Delta e_{\text{global}}(v)$：
     $$g_{\text{2G}}(v) = \frac{|e_{\text{local}}(v) - e_{\text{global}}(v)|}{4H^2} + 0.5\cdot\frac{|\Delta e_{\text{local}}(v) - \Delta e_{\text{global}}(v)|}{4H^2}$$
   - 将 $g_{\text{2G}}(v)$ 注入 `evidence_balance` 账本，并以调制因子 $1 + \min(0.85,\; 1.6\cdot g_{\text{2G}}(v))$ 放大 EIG，优先把探测/契约核验预算导向局部与全局语义撕裂的冲突节点。

---

## 12. 按需 Mini-CEGAR 精化与非代码安全元数据注入（`hnuhound/cegar_refiner.py`）

为解决静态闭环收敛后信息耗尽的问题（Clarke et al., CAV 2000 CEGAR），在不引入外部依赖的前提下通过两条正交通道按需注入真实新信息（$\Delta I > 0$）：

1. **非代码信任边界元数据注入（`extract_security_metadata`）**：
   - 解析 OpenHarmony `*.idl`、`sa_profile/*.json`、`*.cfg`（`uid`、`CAP_*` 能力与特权权限）、Android `*file_paths*.xml` / `network_security_config.xml` 与 Web 全局鉴权中间件，转化为标准观测写入卡尔曼控制器并校准 `Impact`。
2. **按需 Mini-CEGAR 深层精化（`run_demand_driven_cegar`）**：
   - 仅对每轮 Top-$M$ 最高 EIG 且**尚未探测过**的 `UNPROVEN` 节点执行 4 项 Pass-0 未覆盖的细粒度分析（前序支配守卫、2 跳调用方实参污点/常量溯源、被调自定义校验函数体钻取、头文件/类 `const` 成员不变量），经卡尔曼控制器一次性吸收并沿图阻尼扩散，确保零重复计分。

---

## 13. 三轴法定人数、攻击面收敛与确定性验证闭环（`hnuhound/security_audit_v216.py`，`v2.16.0`）

在连续贝叶斯对数几率主干与双图截断能量差（第 11.4 节）的基础上，`v2.16.0` 进一步引入五项正交且零依赖的确定性审计机制：

1. **三轴法定人数门控（Deterministic 3-Axis Quorum，`evaluate_three_axis_quorum`）**：
   - **与 Log-Odds 和 BSD 双图能量差的分工**：Log-Odds 负责连续概率累加排序，BSD 双图能量差 $g_{\text{2G}}(v)$ 负责检测局部/全局图视图冲突并触发 EIG 探针，而 3-Axis Quorum 负责**离散维度置信度认证**——将证据拆分为独立三轴：
     - $A_1$（Reachability）：入口点、入口可达、早期未鉴权解析暴露或跨过程链可达；
     - $A_2$（Impact / Sink）：高危安全汇点、显式不变量违背或高危害得分；
     - $A_3$（Missing Defenses）：`K3 = VIOLATED`、无守卫 `UNPROVEN`、正向因果 ACE 或反证为空。
   - 按命中轴数 $q = A_1 + A_2 + A_3 \in \{0,1,2,3\}$ 分级（`HIGH` $q=3$、`MEDIUM` $q=2$、`LOW` $q \le 1$）；仅对非 `VIOLATED` 的单轴节点（$q \le 1$）施加有界衰减 $\Delta \ell_{\text{quorum}} = -0.45$，严守“不覆盖确定性 K3 逻辑判决”的不变量。
2. **早期可达性与配置交互冲突检测（`analyze_attack_surface_exposure`）**：
   - 对未鉴权/外部可达入口上直接承载复杂解析原语（反序列化、XML/Zip/Tar/ASN.1/二进制包解析）的节点标记 `early_reachability`，提升攻击面收敛优先级；
   - 跨配置文件检测 fail-open 交互组合（例如 `AndroidManifest.xml` 中导出 `ContentProvider` 同时开启 `grantUriPermissions="true"` 却缺少 `readPermission`/`writePermission`，或 `usesCleartextTraffic`/`debuggable` 与安全配置冲突）。
3. **冷路径循环偏移与溢出分支不变量（`detect_cold_path_loop_overflow`）**：
   - 针对 C/C++ 与固件分片缓冲拷贝循环，识别 `if (total > MAX)` 溢出处理冷路径中的反向相减（`total - MAX` 替代剩余容量 `MAX - total`）以及目标指针按累计总量推进（`dst += total` 对比单次 `memcpy(..., copy)`），直接产出确定性 K3 `VIOLATED`（`cold_path_loop_overflow`）。
4. **自动化变体扩展（`expand_confirmed_variants`）**：
   - 以全仓 `VIOLATED` 与 `confirmed_tp` 节点为种子集，计算候选 `UNPROVEN` 节点与种子在信号集与调用 API 指纹上的加权 Jaccard 相似度，自动关联同构兄弟变体并标注 `variant_expansion`。
5. **可编辑威胁模型、SARIF 2.1.0 分诊与补丁反事实二阶段验证**：
   - `apply_threat_model` 支持按 `Public` / `Gated` / `Private` 暴露等级与路径/信号规则做可审计的 LLR 偏置校准；
   - `triage_sarif_findings` 将外部工具 SARIF 2.1.0 结果与 Hnuhound 的 K3/反证/3-Axis 证据交叉核验，输出 `confirmed` / `not_actionable` / `needs_review`，并遵循“缺失内部运行时配置上下文不得作为误报压制依据”的保守原则；
   - `verify_patch_counterfactual` 对比补丁前后的 `VIOLATED` 集合与高危节点，确定性给出 `PASS`、`INCOMPLETE_FIX` 或 `REGRESSION_INTRODUCED`。
