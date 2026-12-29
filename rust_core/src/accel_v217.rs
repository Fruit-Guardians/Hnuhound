//! v2.17.0 High-Frequency Rust Performance Kernels:
//! 1. `hnuhound_effective_ranks_batch_json`: Rayon-parallel Gram + Cyclic Jacobi
//!    eigendecomposition + Roy-Vetterli effective rank across shards.
//! 2. `hnuhound_cp_als_3d_json`: Native sparse 3rd-order CP-ALS tensor decomposition.
//! 3. `hnuhound_batch_causality_json`: Rayon-parallel field-sensitive 2-hop
//!    intraprocedural causal SCM attribution (`analyze_intra_procedural_causality`).

use std::collections::{HashMap, HashSet};
use std::os::raw::c_char;
use std::sync::OnceLock;

use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::{from_c_str, to_c_string_ptr};

// ============================================================================
// 1. PARALLEL JACOBI EIGENSOLVER & EFFECTIVE NUMERICAL RANK
// ============================================================================

#[derive(Deserialize)]
struct ShardMatrixIn {
    shard_id: String,
    matrix: Vec<Vec<f64>>,
}

#[derive(Deserialize)]
struct EffectiveRanksBatchReq {
    shards: Vec<ShardMatrixIn>,
    #[serde(default = "default_eps")]
    eps: f64,
}

fn default_eps() -> f64 {
    1e-9
}

#[derive(Serialize)]
struct EffectiveRankOut {
    effective_rank: f64,
    sigmas: Vec<f64>,
    left_singular_vectors: Vec<Vec<f64>>,
}

#[derive(Serialize)]
struct EffectiveRanksBatchResp {
    ranks: HashMap<String, EffectiveRankOut>,
}

fn symmetric_jacobi_eigen_rs(
    mat: &[Vec<f64>],
    max_sweeps: usize,
    tol: f64,
) -> (Vec<f64>, Vec<Vec<f64>>) {
    let n = mat.len();
    if n == 0 {
        return (Vec::new(), Vec::new());
    }
    if n == 1 {
        return (vec![mat[0][0]], vec![vec![1.0]]);
    }

    let mut a = vec![0.0_f64; n * n];
    let mut v = vec![0.0_f64; n * n];
    for i in 0..n {
        for j in 0..n {
            a[i * n + j] = mat[i][j];
        }
        v[i * n + i] = 1.0;
    }

    for _ in 0..max_sweeps {
        let mut max_off = 0.0_f64;
        for p in 0..(n - 1) {
            for q in (p + 1)..n {
                let apq = a[p * n + q];
                let abs_apq = apq.abs();
                if abs_apq > max_off {
                    max_off = abs_apq;
                }
                if abs_apq <= tol {
                    continue;
                }
                let app = a[p * n + p];
                let aqq = a[q * n + q];
                let tau = (aqq - app) / (2.0 * apq);
                let t = if tau >= 0.0 {
                    1.0 / (tau + (1.0 + tau * tau).sqrt())
                } else {
                    -1.0 / (-tau + (1.0 + tau * tau).sqrt())
                };
                let c = 1.0 / (1.0 + t * t).sqrt();
                let s = t * c;

                a[p * n + p] = app - t * apq;
                a[q * n + q] = aqq + t * apq;
                a[p * n + q] = 0.0;
                a[q * n + p] = 0.0;

                for r in 0..n {
                    if r == p || r == q {
                        continue;
                    }
                    let arp = a[r * n + p];
                    let arq = a[r * n + q];
                    let nrp = c * arp - s * arq;
                    let nrq = s * arp + c * arq;
                    a[r * n + p] = nrp;
                    a[p * n + r] = nrp;
                    a[r * n + q] = nrq;
                    a[q * n + r] = nrq;
                }

                for r in 0..n {
                    let vrp = v[r * n + p];
                    let vrq = v[r * n + q];
                    v[r * n + p] = c * vrp - s * vrq;
                    v[r * n + q] = s * vrp + c * vrq;
                }
            }
        }
        if max_off <= tol {
            break;
        }
    }

    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&i, &j| {
        a[j * n + j]
            .partial_cmp(&a[i * n + i])
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| i.cmp(&j))
    });

    let eigvals: Vec<f64> = order.iter().map(|&idx| a[idx * n + idx]).collect();
    let eigvecs: Vec<Vec<f64>> = order
        .iter()
        .map(|&idx| (0..n).map(|row| v[row * n + idx]).collect())
        .collect();
    (eigvals, eigvecs)
}

fn compute_matrix_effective_rank_rs(matrix: &[Vec<f64>], eps: f64) -> EffectiveRankOut {
    if matrix.is_empty() || matrix[0].is_empty() {
        return EffectiveRankOut {
            effective_rank: 0.0,
            sigmas: Vec::new(),
            left_singular_vectors: Vec::new(),
        };
    }
    let m = matrix.len();
    let n = matrix[0].len();
    let mut sigmas: Vec<f64> = Vec::new();
    let mut u_vecs: Vec<Vec<f64>> = Vec::new();

    if m <= n {
        let mut gram = vec![vec![0.0_f64; m]; m];
        for i in 0..m {
            let mi = &matrix[i];
            for j in i..m {
                let mj = &matrix[j];
                let mut val = 0.0_f64;
                for k in 0..n {
                    val += mi[k] * mj[k];
                }
                gram[i][j] = val;
                gram[j][i] = val;
            }
        }
        let (eigvals, eigvecs) = symmetric_jacobi_eigen_rs(&gram, 24, 1e-10);
        let max_lam = eigvals.first().copied().unwrap_or(0.0);
        let lam_cutoff = (eps * eps).max(max_lam * 1e-12);
        for (lam, vec) in eigvals.into_iter().zip(eigvecs.into_iter()) {
            if lam > lam_cutoff {
                sigmas.push(lam.sqrt());
                u_vecs.push(vec);
            }
        }
    } else {
        let mut gram = vec![vec![0.0_f64; n]; n];
        for i in 0..n {
            for j in i..n {
                let mut val = 0.0_f64;
                for r in 0..m {
                    val += matrix[r][i] * matrix[r][j];
                }
                gram[i][j] = val;
                gram[j][i] = val;
            }
        }
        let (eigvals, v_vecs) = symmetric_jacobi_eigen_rs(&gram, 24, 1e-10);
        let max_lam = eigvals.first().copied().unwrap_or(0.0);
        let lam_cutoff = (eps * eps).max(max_lam * 1e-12);
        for (lam, vvec) in eigvals.into_iter().zip(v_vecs.into_iter()) {
            if lam > lam_cutoff {
                let sig = lam.sqrt();
                sigmas.push(sig);
                let inv_sig = 1.0 / sig;
                let mut u = vec![0.0_f64; m];
                for r in 0..m {
                    let mut acc = 0.0_f64;
                    for c in 0..n {
                        acc += matrix[r][c] * vvec[c];
                    }
                    u[r] = acc * inv_sig;
                }
                u_vecs.push(u);
            }
        }
    }

    if sigmas.is_empty() {
        return EffectiveRankOut {
            effective_rank: 0.0,
            sigmas: Vec::new(),
            left_singular_vectors: Vec::new(),
        };
    }

    let total_sig: f64 = sigmas.iter().sum();
    if total_sig <= eps {
        return EffectiveRankOut {
            effective_rank: 0.0,
            sigmas: Vec::new(),
            left_singular_vectors: Vec::new(),
        };
    }

    let mut entropy = 0.0_f64;
    for &sig in &sigmas {
        let p = sig / total_sig;
        if p > eps {
            entropy -= p * p.ln();
        }
    }
    let r_eff = entropy.exp();
    EffectiveRankOut {
        effective_rank: r_eff,
        sigmas,
        left_singular_vectors: u_vecs,
    }
}

#[no_mangle]
pub extern "C" fn hnuhound_effective_ranks_batch_json(req_ptr: *const c_char) -> *mut c_char {
    let req_str = match unsafe { from_c_str(req_ptr) } {
        Ok(s) => s,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"{e}\"}}")),
    };
    let req: EffectiveRanksBatchReq = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"json_parse:{e}\"}}")),
    };

    let eps = req.eps;
    let pairs: Vec<(String, EffectiveRankOut)> = req
        .shards
        .into_par_iter()
        .map(|sh| {
            let out = compute_matrix_effective_rank_rs(&sh.matrix, eps);
            (sh.shard_id, out)
        })
        .collect();

    let resp = EffectiveRanksBatchResp {
        ranks: pairs.into_iter().collect(),
    };
    to_c_string_ptr(serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}

// ============================================================================
// 2. NATIVE SPARSE 3RD-ORDER CP-ALS TENSOR DECOMPOSITION
// ============================================================================

#[derive(Deserialize)]
struct CpAlsEntryIn {
    i: usize,
    j: usize,
    k: usize,
    val: f64,
}

#[derive(Deserialize)]
struct CpAlsReq {
    entries: Vec<CpAlsEntryIn>,
    shape: [usize; 3],
    #[serde(default = "default_rank")]
    rank: usize,
    #[serde(default = "default_n_iter")]
    n_iter: usize,
    #[serde(default = "default_reg")]
    reg: f64,
}

fn default_rank() -> usize {
    2
}
fn default_n_iter() -> usize {
    18
}
fn default_reg() -> f64 {
    1e-3
}

#[derive(Serialize)]
struct CpAlsResp {
    a: Vec<Vec<f64>>,
    b: Vec<Vec<f64>>,
    c: Vec<Vec<f64>>,
    rel_err: f64,
}

fn solve_small_linear_rs(mat: &[Vec<f64>], rhs: &[f64]) -> Vec<f64> {
    let n = rhs.len();
    let mut a: Vec<Vec<f64>> = (0..n)
        .map(|i| {
            let mut row = mat[i].clone();
            row.push(rhs[i]);
            row
        })
        .collect();

    for col in 0..n {
        let mut pivot = col;
        let mut best = a[col][col].abs();
        for r in (col + 1)..n {
            if a[r][col].abs() > best {
                best = a[r][col].abs();
                pivot = r;
            }
        }
        if best < 1e-12 {
            continue;
        }
        if pivot != col {
            a.swap(col, pivot);
        }
        let diag = a[col][col];
        for c in col..=n {
            a[col][c] /= diag;
        }
        for r in 0..n {
            if r == col {
                continue;
            }
            let factor = a[r][col];
            if factor != 0.0 {
                for c in col..=n {
                    let v = a[col][c];
                    a[r][c] -= factor * v;
                }
            }
        }
    }
    (0..n).map(|i| a[i][n]).collect()
}

fn gram_rs(f: &[Vec<f64>], r: usize) -> Vec<Vec<f64>> {
    let mut g = vec![vec![0.0_f64; r]; r];
    for row in f {
        for p in 0..r {
            let rp = row[p];
            for q in 0..r {
                g[p][q] += rp * row[q];
            }
        }
    }
    g
}

fn update_mode_rs(
    dim: usize,
    grouped: &[Vec<(usize, usize, f64)>],
    f1: &[Vec<f64>],
    f2: &[Vec<f64>],
    r: usize,
    reg: f64,
) -> Vec<Vec<f64>> {
    let g1 = gram_rs(f1, r);
    let g2 = gram_rs(f2, r);
    let mut v_mat = vec![vec![0.0_f64; r]; r];
    for p in 0..r {
        for q in 0..r {
            v_mat[p][q] = g1[p][q] * g2[p][q] + if p == q { reg } else { 0.0 };
        }
    }
    let mut new_f = vec![vec![0.0_f64; r]; dim];
    for (idx, items) in grouped.iter().enumerate() {
        if items.is_empty() {
            continue;
        }
        let mut rhs = vec![0.0_f64; r];
        for &(i1, i2, val) in items {
            let r1 = &f1[i1];
            let r2 = &f2[i2];
            for p in 0..r {
                rhs[p] += val * r1[p] * r2[p];
            }
        }
        new_f[idx] = solve_small_linear_rs(&v_mat, &rhs);
    }
    new_f
}

#[no_mangle]
pub extern "C" fn hnuhound_cp_als_3d_json(req_ptr: *const c_char) -> *mut c_char {
    let req_str = match unsafe { from_c_str(req_ptr) } {
        Ok(s) => s,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"{e}\"}}")),
    };
    let req: CpAlsReq = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"json_parse:{e}\"}}")),
    };

    let [n0, n1, n2] = req.shape;
    let r = req.rank.min(n0).min(n1).min(n2).min(4).max(1);

    let init_factor = |dim: usize| -> Vec<Vec<f64>> {
        (0..dim)
            .map(|i| {
                (0..r)
                    .map(|k| 0.5 + 0.4 * (((i + 1) * (k + 1)) as f64 * 0.73).sin())
                    .collect()
            })
            .collect()
    };

    let mut a = init_factor(n0);
    let mut b = init_factor(n1);
    let mut c = init_factor(n2);

    if req.entries.is_empty() {
        let resp = CpAlsResp {
            a,
            b,
            c,
            rel_err: 0.0,
        };
        return to_c_string_ptr(serde_json::to_string(&resp).unwrap_or_default());
    }

    let mut by_0 = vec![Vec::new(); n0];
    let mut by_1 = vec![Vec::new(); n1];
    let mut by_2 = vec![Vec::new(); n2];
    let mut norm_x_sq = 0.0_f64;

    for e in &req.entries {
        if e.i < n0 && e.j < n1 && e.k < n2 {
            by_0[e.i].push((e.j, e.k, e.val));
            by_1[e.j].push((e.i, e.k, e.val));
            by_2[e.k].push((e.i, e.j, e.val));
            norm_x_sq += e.val * e.val;
        }
    }

    for _ in 0..req.n_iter {
        a = update_mode_rs(n0, &by_0, &b, &c, r, req.reg);
        b = update_mode_rs(n1, &by_1, &a, &c, r, req.reg);
        c = update_mode_rs(n2, &by_2, &a, &b, r, req.reg);
    }

    let mut err_sq = 0.0_f64;
    for e in &req.entries {
        if e.i < n0 && e.j < n1 && e.k < n2 {
            let mut pred = 0.0_f64;
            for p in 0..r {
                pred += a[e.i][p] * b[e.j][p] * c[e.k][p];
            }
            let diff = e.val - pred;
            err_sq += diff * diff;
        }
    }
    let rel_err = ((err_sq / norm_x_sq.max(1e-12)).sqrt() * 10000.0).round() / 10000.0;
    let resp = CpAlsResp { a, b, c, rel_err };
    to_c_string_ptr(serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}

// ============================================================================
// 3. RAYON-PARALLEL INTRAPROCEDURAL CAUSAL SCM ATTRIBUTION
// ============================================================================

#[derive(Deserialize)]
struct CausalityNodeIn {
    node_id: String,
    code: String,
    #[serde(default)]
    has_external_entry: bool,
}

#[derive(Deserialize)]
struct BatchCausalityReq {
    nodes: Vec<CausalityNodeIn>,
}

#[derive(Serialize)]
struct CausalReportOut {
    source_vars: Vec<String>,
    sink_vars: Vec<String>,
    causal_path_linked: bool,
    mediator_blocked: bool,
    constant_sink_only: bool,
    ace: f64,
}

#[derive(Serialize)]
struct BatchCausalityResp {
    reports: HashMap<String, CausalReportOut>,
}

struct CausalRegexes {
    param_list: Regex,
    ident_token: Regex,
    field_access: Regex,
    source_assign: Regex,
    untrusted_rhs: Regex,
    sink_call: Regex,
    const_arg: Regex,
    sanitizer_line: Regex,
    stopwords: HashSet<&'static str>,
}

fn causal_regexes() -> &'static CausalRegexes {
    static RE: OnceLock<CausalRegexes> = OnceLock::new();
    RE.get_or_init(|| {
        let stopwords: HashSet<&'static str> = [
            "int", "void", "char", "bool", "long", "double", "float", "const", "static", "final",
            "public", "private", "protected", "String", "Object", "Bundle", "Intent", "Uri",
            "Request", "Response", "JNIEnv", "jobject", "jstring", "size_t", "uint32_t", "int32_t",
            "uint16_t", "uint64_t", "int64_t", "uint8_t", "std", "string", "vector", "ostream",
            "FILE", "var", "let", "true", "false", "null", "nullptr", "NULL", "this", "self",
            "return", "if", "else", "for", "while", "new", "typeof", "async", "await",
            "reinterpret_cast", "static_cast", "const_cast", "sizeof",
        ]
        .into_iter()
        .collect();

        CausalRegexes {
            param_list: Regex::new(r"\(([^)]{1,450})\)").unwrap(),
            ident_token: Regex::new(r"\$?[A-Za-z_]\w*").unwrap(),
            field_access: Regex::new(r"\$?[A-Za-z_]\w*(?:(?:\.|->)[A-Za-z_]\w*)+").unwrap(),
            source_assign: Regex::new(
                r"(?:(?:final\s+)?(?:const|let|var|auto|[\w:<>*&\s\[\]]+?)\s+)?(\$?[A-Za-z_]\w*(?:(?:\.|->)[A-Za-z_]\w*)?)\s*=\s*([^\n;]+)"
            ).unwrap(),
            untrusted_rhs: Regex::new(
                r"(?:\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input|\b(?:req|ctx)\.(?:query|body|params|headers|cookies)\b|@(?:RequestParam|PathVariable|RequestBody|RequestHeader)\b|\b(?:getIntent|getData|getDataString|getStringExtra|getParcelableExtra|getSerializableExtra|getBundleExtra|getQueryParameter|getQueryParameters|Intent\.parseUri|getParameter|getHeader|getCookies|getInputStream|getNextEntry|readString|readStrongBinder|ReadString|ReadBuffer|ReadRawData|ReadUnpadBuffer|ReadUint32|ReadInt32|ReadInt64|ReadUint64|ReadBool|ReadParcelable|ReadFileDescriptor|ReadCString|copy_from_user|GetStringUTFChars|GetByteArrayElements|HdfSbufRead\w*|fread|read|recv|recvfrom|getenv|getEntry|GetEntry)\s*\()"
            ).unwrap(),
            sink_call: Regex::new(
                r"\b(?:loadUrl|loadDataWithBaseURL|evaluateJavascript|exec|execSync|spawn|spawnSync|system|shell_exec|passthru|popen|proc_open|dlopen|eval|assert|unserialize|rawQuery|execSQL|executeQuery|createNativeQuery|readObject|parseExpression|lookup|openConnection|forName|instantiate|startActivity|startActivityForResult|startService|setResult|FileOutputStream|FileWriter|RandomAccessFile|mysqli?_query|query|include|include_once|require|require_once|readFile|readFileSync|file_get_contents|file_put_contents|openFile|memcpy|memmove|strcpy|strncpy|sprintf|vsprintf|malloc|calloc|realloc|ioctl|mmap|inflate|write|fwrite|fread|open|fopen|unlink|Unmarshalling|ReadFromParcel|fetch|axios\.get|curl_exec)\s*\(([^)\n]{1,220})\)"
            ).unwrap(),
            const_arg: Regex::new(
                r#"^\s*(?:['"`][^'"`$+{}]*['"`]|\d+(?:[uUlL]+)?|0x[0-9a-fA-F]+|true|false|null|nullptr|NULL|sizeof\s*\([^)]+\))\s*$"#
            ).unwrap(),
            sanitizer_line: Regex::new(
                r"(?i)(?:@(?:PreAuthorize|Secured|RolesAllowed)\b|\b(?:getCanonicalPath|PathToRealPath|CanonicalizePath|RealPath|startsWith|equalsIgnoreCase|getHost|getScheme|disallow-doctype-decl|FEATURE_SECURE_PROCESSING|ObjectInputFilter|SimpleEvaluationContext|FLAG_IMMUTABLE|DOMPurify|sanitize|escapeHtml|htmlspecialchars|htmlentities|intval|basename|realpath|filter_var|filter_input|prepare|bindParam|bindValue|escapeshellarg|allowed_classes|checkCallingPermission|VerifyPermission|VerifyCallingPermission\w*|CheckPermission|VerifySystemApp|IsSystemApp|GetCallingUid|GetCallingTokenId|event\.origin|allowedOrigins|jwt\.verify|lock_guard|unique_lock|shared_lock|CHECK_AND_RETURN|CHECK_NULL|SafeMul|CheckOverflow|__builtin_mul_overflow)\b|(?:==|!=)\s*(?:nullptr|NULL)\b|(?:>=?|<=?)\s*(?:MAX_[A-Z0-9_]+|INT_MAX|UINT32_MAX|SIZE_MAX|sizeof\s*\())"
            ).unwrap(),
            stopwords,
        }
    })
}

fn extract_vars_and_fields_rs(expr: &str, re: &CausalRegexes) -> HashSet<String> {
    let mut out = HashSet::new();
    for m in re.ident_token.find_iter(expr) {
        let tok = m.as_str();
        if tok.len() >= 2 && !re.stopwords.contains(tok) {
            out.insert(tok.to_string());
        }
    }
    for m in re.field_access.find_iter(expr) {
        let norm = m.as_str().replace("->", ".");
        if let Some(root) = norm.split('.').next() {
            if root.len() >= 2 && !re.stopwords.contains(root) {
                out.insert(root.to_string());
            }
        }
        out.insert(norm);
    }
    out
}

fn analyze_causality_single_rs(code: &str, has_external_entry: bool) -> CausalReportOut {
    let re = causal_regexes();
    let lines: Vec<&str> = code.lines().collect();
    let mut tainted_vars: HashSet<String> = HashSet::new();
    let mut param_vars: HashSet<String> = HashSet::new();

    let header_end = lines.len().min(4);
    let header_text = lines[..header_end].join(" ");
    if let Some(caps) = re.param_list.captures(&header_text) {
        if let Some(m) = caps.get(1) {
            for seg in m.as_str().split(',') {
                let seg_clean = seg.split('=').next().unwrap_or("").trim();
                let mut last_tok: Option<&str> = None;
                for tm in re.ident_token.find_iter(seg_clean) {
                    let t = tm.as_str();
                    if !re.stopwords.contains(t) {
                        last_tok = Some(t);
                    }
                }
                if let Some(t) = last_tok {
                    param_vars.insert(t.to_string());
                }
            }
        }
    }

    if has_external_entry {
        for p in &param_vars {
            tainted_vars.insert(p.clone());
        }
    }

    let mut sanitized_vars: HashSet<String> = HashSet::new();
    let mut first_guard_line: Option<usize> = None;
    let mut sink_lines: Vec<(usize, String)> = Vec::new();
    let mut assignments: Vec<(usize, String, String)> = Vec::new();

    let has_any_sanitizer = re.sanitizer_line.is_match(code);
    let has_any_sink = re.sink_call.is_match(code);

    for (idx, line) in lines.iter().enumerate() {
        if has_any_sanitizer && re.sanitizer_line.is_match(line) {
            if first_guard_line.is_none() {
                first_guard_line = Some(idx);
            }
            for v in extract_vars_and_fields_rs(line, re) {
                sanitized_vars.insert(v);
            }
        }

        if line.contains('=') {
            if let Some(am) = re.source_assign.captures(line) {
                if let (Some(g1), Some(g2)) = (am.get(1), am.get(2)) {
                    let lhs = g1.as_str().replace("->", ".");
                    let rhs = g2.as_str().to_string();
                    let lhs_root = lhs.split('.').next().unwrap_or("").to_string();
                    if !re.stopwords.contains(lhs_root.as_str()) {
                        let is_untrusted = re.untrusted_rhs.is_match(&rhs);
                        assignments.push((idx, lhs.clone(), rhs));
                        if is_untrusted {
                            tainted_vars.insert(lhs);
                            tainted_vars.insert(lhs_root);
                        }
                    }
                }
            }
        }

        if has_any_sink && line.contains('(') {
            for sm in re.sink_call.captures_iter(line) {
                if let Some(g1) = sm.get(1) {
                    sink_lines.push((idx, g1.as_str().to_string()));
                }
            }
        }
    }

    // 2-hop field-sensitive forward propagation
    for _ in 0..2 {
        for (_, lhs, rhs) in &assignments {
            let rhs_ids = extract_vars_and_fields_rs(rhs, re);
            let touches_taint = rhs_ids
                .iter()
                .any(|id| tainted_vars.contains(id) || param_vars.contains(id));
            if touches_taint {
                if re.sanitizer_line.is_match(rhs) {
                    sanitized_vars.insert(lhs.clone());
                } else {
                    tainted_vars.insert(lhs.clone());
                    if let Some(root) = lhs.split('.').next() {
                        tainted_vars.insert(root.to_string());
                    }
                }
            }
        }
    }

    let mut all_sources: Vec<String> = tainted_vars.union(&param_vars).cloned().collect();
    all_sources.sort();
    all_sources.truncate(8);

    if sink_lines.is_empty() {
        let direct_src = tainted_vars.iter().any(|v| !param_vars.contains(v));
        let ace = if direct_src { 0.14 } else { 0.0 };
        return CausalReportOut {
            source_vars: all_sources,
            sink_vars: Vec::new(),
            causal_path_linked: direct_src,
            mediator_blocked: first_guard_line.is_some(),
            constant_sink_only: false,
            ace,
        };
    }

    let mut sink_vars: HashSet<String> = HashSet::new();
    let mut all_constant = true;
    let mut linked = false;
    let mut blocked = false;
    let mut unblocked_sink_exists = false;

    for (sline_idx, arg_str) in &sink_lines {
        let args: Vec<&str> = arg_str
            .split(',')
            .map(|a| a.trim())
            .filter(|a| !a.is_empty())
            .collect();
        if args.is_empty() {
            continue;
        }
        if !args.iter().all(|a| re.const_arg.is_match(a)) {
            all_constant = false;
        }
        let arg_ids = extract_vars_and_fields_rs(arg_str, re);
        for id in &arg_ids {
            sink_vars.insert(id.clone());
        }

        let direct_untrusted_in_arg = re.untrusted_rhs.is_match(arg_str);
        let shared_taint = arg_ids
            .iter()
            .any(|id| tainted_vars.contains(id) || param_vars.contains(id));
        if direct_untrusted_in_arg || shared_taint {
            linked = true;
            let this_blocked = arg_ids.iter().any(|id| sanitized_vars.contains(id))
                || (first_guard_line.map_or(false, |fg| fg <= *sline_idx) && !direct_untrusted_in_arg);
            if this_blocked {
                blocked = true;
            } else {
                unblocked_sink_exists = true;
            }
        }
    }

    if unblocked_sink_exists {
        blocked = false;
    }

    let direct_non_param = tainted_vars.iter().any(|v| !param_vars.contains(v));
    let ace: f64 = if all_constant {
        -0.30
    } else if linked && !blocked {
        if direct_non_param || has_external_entry {
            0.35
        } else {
            0.24
        }
    } else if linked && blocked {
        -0.10
    } else if !blocked {
        0.06
    } else {
        -0.06
    };

    let mut sink_vars_sorted: Vec<String> = sink_vars.into_iter().collect();
    sink_vars_sorted.sort();
    sink_vars_sorted.truncate(8);

    CausalReportOut {
        source_vars: all_sources,
        sink_vars: sink_vars_sorted,
        causal_path_linked: linked,
        mediator_blocked: blocked,
        constant_sink_only: all_constant,
        ace: (ace * 1000.0).round() / 1000.0,
    }
}

#[no_mangle]
pub extern "C" fn hnuhound_batch_causality_json(req_ptr: *const c_char) -> *mut c_char {
    let req_str = match unsafe { from_c_str(req_ptr) } {
        Ok(s) => s,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"{e}\"}}")),
    };
    let req: BatchCausalityReq = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"json_parse:{e}\"}}")),
    };

    let pairs: Vec<(String, CausalReportOut)> = req
        .nodes
        .into_par_iter()
        .map(|n| {
            let rep = analyze_causality_single_rs(&n.code, n.has_external_entry);
            (n.node_id, rep)
        })
        .collect();

    let resp = BatchCausalityResp {
        reports: pairs.into_iter().collect(),
    };
    to_c_string_ptr(serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}
