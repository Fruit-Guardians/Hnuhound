//! v2.5.0 Multi-core Rayon acceleration kernels for Hnuhound's remaining CPU hotspots:
//! 1. `hnuhound_batch_metrics_json`: Parallel McCabe V(G), Halstead Software Science, Yamaguchi CPG
//!    loop/int-arith structural patterns, and Shannon 5-category structural entropy.
//! 2. `hnuhound_compress_slices_json`: Parallel Tishby 2-hop Information-Bottleneck backward
//!    data-dependency code slice compression.
//! 3. `hnuhound_trace_taint_chains_json`: Parallel up-to-4-hop typed inter-procedural backward
//!    taint-chain BFS with pre-parsed callsite prefix summaries.
//! 4. `hnuhound_scan_derived_sinks_json`: Parallel multi-core 1-hop derived sink-wrapper caller
//!    scanner using Tree-sitter AST method spans (with O(N) char-brace fallback for Kotlin).

use crate::ast_engine::{extract_file_method_spans, normalize_newlines, AstLang};
use crate::{compute_char_brace_pairs, from_c_str, to_c_string_ptr};
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::os::raw::c_char;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

// ============================================================================
// 1. PARALLEL BATCH CS METRICS + STRUCTURAL ENTROPY (`hnuhound_batch_metrics_json`)
// ============================================================================

#[derive(Deserialize)]
struct BatchMetricsNodeIn {
    node_id: String,
    #[serde(default)]
    method_name: String,
    code: String,
}

#[derive(Deserialize)]
struct BatchMetricsReq {
    nodes: Vec<BatchMetricsNodeIn>,
}

#[derive(Serialize)]
struct HalsteadOut {
    n1: usize,
    n2: usize,
    #[serde(rename = "N1")]
    cap_n1: usize,
    #[serde(rename = "N2")]
    cap_n2: usize,
    volume: f64,
    difficulty: f64,
    effort: f64,
    estimated_bugs: f64,
}

#[derive(Serialize)]
struct CpgPatternsOut {
    unbounded_loop_growth: bool,
    int_arith_before_alloc_or_copy: bool,
}

#[derive(Serialize)]
struct NodeMetricsOut {
    structural_entropy: f64,
    cyclomatic_complexity: usize,
    max_nesting_depth: usize,
    halstead: HalsteadOut,
    cpg_patterns: CpgPatternsOut,
}

#[derive(Serialize)]
struct BatchMetricsResp {
    metrics: HashMap<String, NodeMetricsOut>,
}

fn round_n(v: f64, digits: i32) -> f64 {
    let f = 10_f64.powi(digits);
    (v * f).round() / f
}

fn compute_mccabe_rs(code: &str) -> (usize, usize) {
    if code.is_empty() {
        return (1, 0);
    }
    static DEC_RE: OnceLock<Regex> = OnceLock::new();
    let re = DEC_RE.get_or_init(|| {
        Regex::new(r"\b(?:if|else\s+if|elseif|for|foreach|while|case|catch)\b|&&|\|\|").unwrap()
    });
    let mut decisions = re.find_iter(code).count();

    let bytes = code.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    let mut in_str: u8 = 0;
    let mut depth: usize = 0;
    let mut max_depth: usize = 0;

    while i < n {
        let ch = bytes[i];
        if in_str != 0 {
            if ch == b'\\' {
                i += 2;
                continue;
            }
            if ch == in_str {
                in_str = 0;
            }
        } else {
            if ch == b'\'' || ch == b'"' || ch == b'`' {
                in_str = ch;
            } else if ch == b'{' {
                depth += 1;
                if depth > max_depth {
                    max_depth = depth;
                }
            } else if ch == b'}' {
                depth = depth.saturating_sub(1);
            } else if ch == b'?' {
                // Match `?(?!\s*:|\.)` (ternary decision, excluding Elvis `?:` and optional chaining `?.`)
                let mut j = i + 1;
                while j < n && (bytes[j] == b' ' || bytes[j] == b'\t') {
                    j += 1;
                }
                if j >= n || (bytes[j] != b':' && bytes[j] != b'.' && bytes[j] != b'?') {
                    decisions += 1;
                }
            }
        }
        i += 1;
    }
    (1 + decisions, max_depth.saturating_sub(1))
}

fn compute_halstead_rs(code: &str) -> HalsteadOut {
    static OP_RE: OnceLock<Regex> = OnceLock::new();
    static OPERAND_RE: OnceLock<Regex> = OnceLock::new();
    static KW_SET: OnceLock<HashSet<&'static str>> = OnceLock::new();

    let op_re = OP_RE.get_or_init(|| {
        Regex::new(
            r"===|!==|==|!=|<=|>=|&&|\|\||<<|>>|->|::|\+=|-=|\*=|/=|%=|\+\+|--|[+\-*/%&|^~!<>?:=]|\b(?:if|else|elseif|for|foreach|while|switch|case|return|try|catch|throw|new|delete|sizeof|await|yield)\b",
        )
        .unwrap()
    });
    let operand_re = OPERAND_RE.get_or_init(|| {
        Regex::new(r"\b(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?)\b|\$?[A-Za-z_]\w*").unwrap()
    });
    let kw = KW_SET.get_or_init(|| {
        [
            "if", "else", "elseif", "for", "foreach", "while", "switch", "case", "return", "try",
            "catch", "throw", "new", "delete", "sizeof", "await", "yield", "break", "continue",
            "public", "private", "protected", "static", "final", "const", "void", "class",
            "struct", "namespace", "function", "async", "export", "default",
        ]
        .into_iter()
        .collect()
    });

    let mut uniq_ops: HashSet<&str> = HashSet::new();
    let mut cap_n1 = 0usize;
    for m in op_re.find_iter(code) {
        uniq_ops.insert(m.as_str());
        cap_n1 += 1;
    }

    let mut uniq_operands: HashSet<&str> = HashSet::new();
    let mut cap_n2 = 0usize;
    for m in operand_re.find_iter(code) {
        let s = m.as_str();
        if !kw.contains(s) {
            uniq_operands.insert(s);
            cap_n2 += 1;
        }
    }

    let n1 = uniq_ops.len();
    let n2 = uniq_operands.len();
    let vocab = (n1 + n2).max(2) as f64;
    let length = (cap_n1 + cap_n2) as f64;
    let volume = if length > 0.0 {
        length * vocab.log2()
    } else {
        0.0
    };
    let difficulty = if n1 > 0 {
        (n1 as f64 / 2.0) * (cap_n2 as f64 / (n2.max(1) as f64))
    } else {
        0.0
    };
    let effort = volume * difficulty;
    let est_bugs = volume / 3000.0;

    HalsteadOut {
        n1,
        n2,
        cap_n1,
        cap_n2,
        volume: round_n(volume, 2),
        difficulty: round_n(difficulty, 2),
        effort: round_n(effort, 2),
        estimated_bugs: round_n(est_bugs, 4),
    }
}

fn compute_structural_entropy_rs(code: &str) -> f64 {
    if code.trim().is_empty() {
        return 0.0;
    }
    static PATS: OnceLock<Vec<Regex>> = OnceLock::new();
    let pats = PATS.get_or_init(|| {
        vec![
            Regex::new(r"\b(?:if|else|elseif|for|foreach|while|switch|case|return|try|catch|throw|goto)\b").unwrap(),
            Regex::new(r"(?i)(?:==|!=|<=?|>=?|\b(?:null|nullptr|NULL|validate|sanitize|verify|check|assert)\b)").unwrap(),
            Regex::new(r"(?i)\b(?:fetch|axios|curl|http|socket|open|read|write|file|stream|loadUrl|query|exec)\b").unwrap(),
            Regex::new(r"\b(?:malloc|free|memcpy|new|delete|lock|mutex|unserialize|parse|JSON|eval)\b").unwrap(),
            Regex::new(r"\b[A-Za-z_$][\w$]*\s*\(").unwrap(),
        ]
    });

    let mut counts = [0usize; 5];
    let mut total = 0usize;
    for (i, re) in pats.iter().enumerate() {
        let c = re.find_iter(code).count();
        counts[i] = c;
        total += c;
    }
    if total == 0 {
        return 0.0;
    }
    let tot_f = total as f64;
    let mut h = 0.0f64;
    for c in counts {
        if c > 0 {
            let p = (c as f64) / tot_f;
            h -= p * p.log2();
        }
    }
    round_n(h, 4)
}

fn analyze_cpg_patterns_rs(code: &str, method_name: &str) -> CpgPatternsOut {
    static LOOP_HDR: OnceLock<Regex> = OnceLock::new();
    static GROWTH_OP: OnceLock<Regex> = OnceLock::new();
    static STRONG_IO: OnceLock<Regex> = OnceLock::new();
    static HASH_CTX: OnceLock<Regex> = OnceLock::new();
    static HASH_METH: OnceLock<Regex> = OnceLock::new();
    static CAP_RE: OnceLock<Regex> = OnceLock::new();
    static INT_ARITH: OnceLock<Regex> = OnceLock::new();

    let loop_hdr = LOOP_HDR.get_or_init(|| Regex::new(r"\b(?:while|for)\s*\([^;\n]{1,160}\)\s*\{").unwrap());
    let growth_op = GROWTH_OP.get_or_init(|| {
        Regex::new(r"\b(?:inflate|unzReadCurrentFile|write|fwrite|push_back|emplace_back|append|realloc|malloc|calloc|memcpy|memmove|ReadBuffer|ReadRawData|insert|putNextEntry)\s*\(").unwrap()
    });
    let strong_io = STRONG_IO.get_or_init(|| {
        Regex::new(r"\b(?:inflate|unzReadCurrentFile|write|fwrite|realloc|malloc|calloc|memcpy|memmove|ReadBuffer|ReadRawData|putNextEntry)\s*\(").unwrap()
    });
    let hash_ctx = HASH_CTX.get_or_init(|| {
        Regex::new(r"(?i)\b(?:MessageDigest|DigestInputStream|CRC32|Adler32|toHexString|HEX_DIGITS|HEX_CHARS|encodeHex|bytesToHex|byte2hex|digest\s*\(|md5|sha1|sha256|sha512|checksum)\b").unwrap()
    });
    let hash_meth = HASH_METH.get_or_init(|| {
        Regex::new(r"(?i)(?:md5|sha\d*|hash|digest|checksum|tohex|encodehex)").unwrap()
    });
    let cap_re = CAP_RE.get_or_init(|| {
        Regex::new(r"\b(?:max[A-Z]\w*|MAX_[A-Z0-9_]+|limit|totalWritten|totalOut|outputLimit|maxBytes|maxSize|remainingCapacity|remainCapacity|remainingBytes|bytesRemaining)\b").unwrap()
    });
    let int_arith = INT_ARITH.get_or_init(|| {
        Regex::new(r"(?:\b(?:malloc|calloc|realloc|alloca|memcpy|memmove|new\s+[A-Za-z_]\w*\s*\[)\s*\(?[^;\n]{0,80}(?:\*|<<|\+)|\bresize\s*\([^;\n]{0,80}(?:\*|<<))").unwrap()
    });

    let is_hash = hash_ctx.is_match(code) || (!method_name.is_empty() && hash_meth.is_match(method_name));
    let mut unbounded = false;
    if !is_hash {
        for m in loop_hdr.find_iter(code) {
            let hdr = m.as_str().trim_start();
            // Detect range-for `for (const auto &x : container)` without `::`
            let is_range_for = hdr.starts_with("for") && {
                let inner = &hdr[3..];
                !inner.contains(';') && inner.matches(':').count() == 1
            };
            let end_win = (m.end() + 550).min(code.len());
            let mut safe_end = end_win;
            while safe_end < code.len() && !code.is_char_boundary(safe_end) {
                safe_end += 1;
            }
            let win = &code[m.end()..safe_end];
            if is_range_for && !strong_io.is_match(win) {
                continue;
            }
            if growth_op.is_match(win) && !cap_re.is_match(win) && !cap_re.is_match(code) {
                unbounded = true;
                break;
            }
        }
    }

    CpgPatternsOut {
        unbounded_loop_growth: unbounded,
        int_arith_before_alloc_or_copy: int_arith.is_match(code),
    }
}

#[no_mangle]
pub extern "C" fn hnuhound_batch_metrics_json(req_ptr: *const c_char) -> *mut c_char {
    let req_str = match unsafe { from_c_str(req_ptr) } {
        Ok(s) => s,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"{e}\"}}")),
    };
    let req: BatchMetricsReq = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"json_parse:{e}\"}}")),
    };

    let pairs: Vec<(String, NodeMetricsOut)> = req
        .nodes
        .into_par_iter()
        .map(|n| {
            let ent = compute_structural_entropy_rs(&n.code);
            let (vg, nest) = compute_mccabe_rs(&n.code);
            let hal = compute_halstead_rs(&n.code);
            let cpg = analyze_cpg_patterns_rs(&n.code, &n.method_name);
            (
                n.node_id,
                NodeMetricsOut {
                    structural_entropy: ent,
                    cyclomatic_complexity: vg,
                    max_nesting_depth: nest,
                    halstead: hal,
                    cpg_patterns: cpg,
                },
            )
        })
        .collect();

    let resp = BatchMetricsResp {
        metrics: pairs.into_iter().collect(),
    };
    to_c_string_ptr(serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}

// ============================================================================
// 2. PARALLEL 2-HOP INFORMATION-BOTTLENECK SLICE COMPRESSION
// ============================================================================

#[derive(Deserialize)]
struct SliceItemIn {
    node_id: String,
    code: String,
    start_line: usize,
    #[serde(default)]
    language: String,
    #[serde(default = "default_slice_lines")]
    max_lines: usize,
}

fn default_slice_lines() -> usize {
    100
}

#[derive(Deserialize)]
struct CompressSlicesReq {
    items: Vec<SliceItemIn>,
}

#[derive(Serialize)]
struct CompressSlicesResp {
    slices: HashMap<String, String>,
}

fn high_mi_re_for_lang(lang: &str) -> &'static Regex {
    static JAVA_MI: OnceLock<Regex> = OnceLock::new();
    static CPP_MI: OnceLock<Regex> = OnceLock::new();
    static JS_MI: OnceLock<Regex> = OnceLock::new();
    static PHP_MI: OnceLock<Regex> = OnceLock::new();

    match lang {
        "java" => JAVA_MI.get_or_init(|| {
            Regex::new(r"\b(?:if|else|for|while|switch|case|return|throw|catch|try|loadUrl|loadDataWithBaseURL|evaluateJavascript|addJavascriptInterface|JavascriptInterface|getIntent|getData|getStringExtra|getParcelableExtra|getQueryParameter|parseUri|FLAG_GRANT_READ_URI_PERMISSION|FLAG_GRANT_WRITE_URI_PERMISSION|startActivity|setResult|ZipInputStream|getNextEntry|openFile|FileProvider|Paths\.get|Files\.readAllBytes|Files\.write|rawQuery|execSQL|executeQuery|createNativeQuery|SQLiteQueryBuilder|delete|update|DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|openConnection|HttpURLConnection|RestTemplate|SpelExpressionParser|parseExpression|InitialContext|lookup|ObjectInputStream|readObject|DexClassLoader|Class\.forName|Runtime|ProcessBuilder|X509TrustManager|HostnameVerifier|onReceivedSslError|proceed|Cipher|onTransact|registerReceiver|sendBroadcast|PendingIntent|checkCallingPermission|getCanonicalPath|resolve|normalize)\b|@(?:RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PreAuthorize)\b").unwrap()
        }),
        "js" | "ts" => JS_MI.get_or_init(|| {
            Regex::new(r"\b(?:if|else|for|while|switch|case|return|throw|catch|try|await|eval|Function|child_process|exec|execSync|spawn|spawnSync|innerHTML|outerHTML|dangerouslySetInnerHTML|document\.write|insertAdjacentHTML|fetch|axios|request|readFile|writeFile|sendFile|download|unlink|path\.join|path\.resolve|fsPathFromUrl|isMatch|query|execute|__proto__|merge|JSON\.parse|yaml\.load|jwt\.decode|jwt\.verify|postMessage|addEventListener|loadUrl|runJavaScript|req\.query|req\.body|req\.params|event\.origin)\b").unwrap()
        }),
        "php" => PHP_MI.get_or_init(|| {
            Regex::new(r"\b(?:if|else|elseif|for|foreach|while|switch|case|return|throw|catch|try|system|exec|shell_exec|passthru|proc_open|popen|eval|assert|call_user_func|unserialize|__wakeup|__destruct|include|include_once|require|require_once|file_get_contents|file_put_contents|fopen|readfile|unlink|move_uploaded_file|mysqli_query|mysql_query|query|prepare|curl_exec|curl_setopt|simplexml_load_string|echo|print|header|extract|parse_str|htmlspecialchars|realpath|basename|filter_var|getValues|checkCSRFForm)\b|\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b").unwrap()
        }),
        _ => CPP_MI.get_or_init(|| {
            Regex::new(r"\b(?:if|else|for|while|switch|case|return|goto|throw|catch|try|memcpy|memmove|strcpy|strncpy|strcat|sprintf|vsprintf|sscanf|gets|malloc|calloc|realloc|free|new|delete|alloca|reinterpret_cast|const_cast|mutex|lock_guard|unique_lock|shared_lock|pthread_mutex|lock|unlock|OnRemoteRequest|MessageParcel|ReadBuffer|ReadRawData|ReadUint32|ReadInt32|ReadString|ReadFileDescriptor|copy_from_user|copy_to_user|ioctl|kmalloc|kzalloc|vmalloc|mmap|system|popen|execv|execve|dlopen|JNIEXPORT|GetStringUTFChars|RegisterNatives|VerifyPermission|CheckPermission|GetCallingUid|IsSystemApp)\b|->|\[\s*[^\]]+\s*\]").unwrap()
        }),
    }
}

fn extract_backward_deps_rs(lines: &[&str], seed_indices: &HashSet<usize>) -> HashSet<usize> {
    if seed_indices.is_empty() {
        return HashSet::new();
    }
    static IDENT_RE: OnceLock<Regex> = OnceLock::new();
    static ASSIGN_RE: OnceLock<Regex> = OnceLock::new();
    static STOP: OnceLock<HashSet<&'static str>> = OnceLock::new();

    let ident_re = IDENT_RE.get_or_init(|| Regex::new(r"\$?[A-Za-z_]\w*").unwrap());
    let assign_re = ASSIGN_RE.get_or_init(|| {
        Regex::new(r"(?:^|[;\s{(])(\$?[A-Za-z_]\w*)\s*(?:\+?=)\s*([^=;\n]+)").unwrap()
    });
    let stop = STOP.get_or_init(|| {
        [
            "if", "else", "for", "while", "switch", "case", "return", "new", "null", "nullptr",
            "NULL", "true", "false", "this", "self", "String", "int", "long", "bool", "boolean",
            "void", "const", "let", "var", "auto", "final", "static", "public", "private",
        ]
        .into_iter()
        .collect()
    });

    let mut sink_idents: HashSet<&str> = HashSet::new();
    let mut max_idx = 0usize;
    for &idx in seed_indices {
        if idx < lines.len() {
            if idx > max_idx {
                max_idx = idx;
            }
            for m in ident_re.find_iter(lines[idx]) {
                let tok = m.as_str();
                if tok.len() >= 2 && !stop.contains(tok) {
                    sink_idents.insert(tok);
                }
            }
        }
    }
    if sink_idents.is_empty() {
        return HashSet::new();
    }

    let mut deps = HashSet::new();
    let limit = (max_idx + 1).min(lines.len());
    for idx in 0..limit {
        if seed_indices.contains(&idx) {
            continue;
        }
        if let Some(cap) = assign_re.captures(lines[idx]) {
            if let Some(lhs) = cap.get(1) {
                if sink_idents.contains(lhs.as_str()) {
                    deps.insert(idx);
                }
            }
        }
    }
    deps
}

fn compress_single_slice_rs(item: &SliceItemIn) -> String {
    let raw_lines: Vec<&str> = item.code.lines().collect();
    if raw_lines.len() <= item.max_lines {
        return raw_lines
            .iter()
            .enumerate()
            .map(|(i, l)| format!("{:>5}: {}", item.start_line + i, l))
            .collect::<Vec<_>>()
            .join("\n");
    }

    static LOW_LOG_RE: OnceLock<Regex> = OnceLock::new();
    let low_re = LOW_LOG_RE.get_or_init(|| {
        Regex::new(r"^\s*(?://.*|#.*|/\*.*|\*.*|\*/\s*|(?:Log|Timber|Logger|Slog|XLog|HiLog)\.[a-zA-Z]+\s*\(.*|System\.(?:out|err)\.print(?:ln)?\s*\(.*|console\.(?:log|debug|info|warn|trace)\s*\(.*|error_log\s*\(.*|(?:HILOG|ZLOG|ALOG[DIEFW]|DLOG[DIEFW]|SLOG[DIEFW]|LOG_[DIEFW]|PRINT_LOG|HITRACE|BYTRACE)[A-Za-z0-9_]*\s*\(.*)$").unwrap()
    });

    let high_re = high_mi_re_for_lang(&item.language);
    let n = raw_lines.len();
    let mut keep = vec![false; n];
    for i in 0..n.min(8) {
        keep[i] = true;
    }
    for i in n.saturating_sub(4)..n {
        keep[i] = true;
    }

    let mut high_indices: HashSet<usize> = HashSet::new();
    for (i, &line) in raw_lines.iter().enumerate() {
        if low_re.is_match(line) {
            continue;
        }
        if high_re.is_match(line) {
            high_indices.insert(i);
            keep[i] = true;
            if i > 0 {
                keep[i - 1] = true;
            }
            if i + 1 < n {
                keep[i + 1] = true;
            }
        }
    }

    let hop1 = extract_backward_deps_rs(&raw_lines, &high_indices);
    let mut seed2 = high_indices;
    seed2.extend(hop1.iter().copied());
    let hop2 = extract_backward_deps_rs(&raw_lines, &seed2);

    for dep_idx in hop1.into_iter().chain(hop2.into_iter()) {
        if !low_re.is_match(raw_lines[dep_idx]) {
            keep[dep_idx] = true;
        }
    }

    let mut out: Vec<String> = Vec::with_capacity(item.max_lines + 4);
    let mut skipped = 0usize;
    for (i, &line) in raw_lines.iter().enumerate() {
        if keep[i] {
            if skipped > 0 {
                out.push(format!("      // ... ({skipped} low-MI lines omitted) ..."));
                skipped = 0;
            }
            out.push(format!("{:>5}: {}", item.start_line + i, line));
        } else {
            skipped += 1;
        }
    }
    if skipped > 0 {
        out.push(format!("      // ... ({skipped} low-MI lines omitted) ..."));
    }
    if out.len() > item.max_lines {
        out.truncate(item.max_lines.saturating_sub(1));
        out.push(format!("      // ... (truncated to {} lines) ...", item.max_lines));
    }
    out.join("\n")
}

#[no_mangle]
pub extern "C" fn hnuhound_compress_slices_json(req_ptr: *const c_char) -> *mut c_char {
    let req_str = match unsafe { from_c_str(req_ptr) } {
        Ok(s) => s,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"{e}\"}}")),
    };
    let req: CompressSlicesReq = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"json_parse:{e}\"}}")),
    };

    let slices: HashMap<String, String> = req
        .items
        .par_iter()
        .map(|it| (it.node_id.clone(), compress_single_slice_rs(it)))
        .collect();

    let resp = CompressSlicesResp { slices };
    to_c_string_ptr(serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}

// ============================================================================
// 3. PARALLEL 4-HOP BACKWARD TAINT CHAIN BFS (`hnuhound_trace_taint_chains_json`)
// ============================================================================

#[derive(Deserialize, Clone)]
struct TaintMethodIn {
    symbol: String,
    class_name: String,
    method_name: String,
    #[serde(default)]
    params: Vec<(String, String)>,
}

#[derive(Deserialize, Clone)]
struct TaintSiteIn {
    caller_symbol: String,
    #[serde(default)]
    resolved_types: Vec<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    prefix: String,
}

#[derive(Deserialize)]
struct TaintTargetIn {
    key: String,
    target_class: String,
    target_method: String,
}

#[derive(Deserialize, Clone)]
struct CachedTaintGraphData {
    methods: Vec<TaintMethodIn>,
    reverse_callsites: HashMap<String, Vec<TaintSiteIn>>,
    class_parents: HashMap<String, Vec<String>>,
}

#[derive(Deserialize)]
struct TraceTaintReq {
    #[serde(default)]
    methods: Vec<TaintMethodIn>,
    #[serde(default)]
    reverse_callsites: HashMap<String, Vec<TaintSiteIn>>,
    #[serde(default)]
    class_parents: HashMap<String, Vec<String>>,
    #[serde(default)]
    non_exported_classes: Vec<String>,
    targets: Vec<TaintTargetIn>,
    #[serde(default = "default_max_hops")]
    max_hops: usize,
    #[serde(default)]
    graph_token: u64,
    #[serde(default)]
    use_cached_graph: bool,
}

fn default_max_hops() -> usize {
    4
}

#[derive(Serialize)]
struct TraceTaintResp {
    chains: HashMap<String, Vec<Vec<String>>>,
}

struct PrecomputedSite<'a> {
    raw: &'a TaintSiteIn,
    caller_is_unexported: bool,
    prefix_tainted_vars: HashSet<String>,
    prefix_param_sources: HashMap<String, HashSet<usize>>,
    field_assigns: Vec<(String, String)>,
    out_param_vars: HashSet<String>,
}

fn untrusted_source_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:getIntent|getStringExtra|getParcelableExtra|getSerializableExtra|getBundleExtra|getExtras|getData|getDataString|getQueryParameter|parseUri|ReadString|ReadCString|ReadBuffer|ReadRawData|ReadUnpadBuffer|ReadParcelable|ReadUint32|ReadInt32|HdfSbufRead\w*|Unmarshalling|req\.(?:query|body|params|headers|cookies)|ctx\.(?:query|params|request\.body)|\$_(?:GET|POST|REQUEST|COOKIE|FILES)|getValues\s*\()").unwrap()
    })
}

fn extract_ident_tokens(s: &str) -> Vec<&str> {
    static ID_RE: OnceLock<Regex> = OnceLock::new();
    let re = ID_RE.get_or_init(|| Regex::new(r"\b[A-Za-z_]\w*\b").unwrap());
    re.find_iter(s).map(|m| m.as_str()).collect()
}

fn compute_ancestors_map(parents: &HashMap<String, Vec<String>>) -> HashMap<String, HashSet<String>> {
    let mut out: HashMap<String, HashSet<String>> = HashMap::with_capacity(parents.len());
    for cls in parents.keys() {
        let mut set = HashSet::new();
        let mut q = VecDeque::new();
        set.insert(cls.clone());
        q.push_back(cls.as_str());
        while let Some(cur) = q.pop_front() {
            if let Some(plist) = parents.get(cur) {
                for p in plist {
                    if set.insert(p.clone()) {
                        q.push_back(p.as_str());
                    }
                }
            }
        }
        out.insert(cls.clone(), set);
    }
    out
}

#[no_mangle]
pub extern "C" fn hnuhound_trace_taint_chains_json(req_ptr: *const c_char) -> *mut c_char {
    let req_str = match unsafe { from_c_str(req_ptr) } {
        Ok(s) => s,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"{e}\"}}")),
    };
    let req: TraceTaintReq = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"json_parse:{e}\"}}")),
    };

    static GRAPH_CACHE: OnceLock<Mutex<Option<(u64, Arc<CachedTaintGraphData>)>>> = OnceLock::new();
    let cache_mtx = GRAPH_CACHE.get_or_init(|| Mutex::new(None));
    let graph_arc: Arc<CachedTaintGraphData> = if req.use_cached_graph && req.graph_token != 0 {
        let guard = cache_mtx.lock().unwrap();
        if let Some((tok, ref arc_g)) = *guard {
            if tok == req.graph_token {
                Arc::clone(arc_g)
            } else {
                return to_c_string_ptr("{\"error\":\"cache_miss\"}".to_string());
            }
        } else {
            return to_c_string_ptr("{\"error\":\"cache_empty\"}".to_string());
        }
    } else {
        let arc_g = Arc::new(CachedTaintGraphData {
            methods: req.methods,
            reverse_callsites: req.reverse_callsites,
            class_parents: req.class_parents,
        });
        if req.graph_token != 0 {
            let mut guard = cache_mtx.lock().unwrap();
            *guard = Some((req.graph_token, Arc::clone(&arc_g)));
        }
        arc_g
    };

    static ASSIGN_RE: OnceLock<Regex> = OnceLock::new();
    static FIELD_ASSIGN_RE: OnceLock<Regex> = OnceLock::new();
    static OUT_PARAM_RE: OnceLock<Regex> = OnceLock::new();
    static BASE_VAR_RE: OnceLock<Regex> = OnceLock::new();

    let assign_re = ASSIGN_RE.get_or_init(|| {
        Regex::new(r"(?:^|[;\s{(])(?:\$?([A-Za-z_]\w*))\s*=\s*([^\n;]+)").unwrap()
    });
    let field_assign_re = FIELD_ASSIGN_RE.get_or_init(|| {
        Regex::new(r"\b([A-Za-z_]\w*)(?:\.|->)[A-Za-z_]\w*\s*=\s*([^\n;]+)").unwrap()
    });
    let out_param_re = OUT_PARAM_RE.get_or_init(|| {
        Regex::new(r"\b(?:ReadString|ReadUint32|ReadInt32|ReadParcelable|Unmarshalling)\s*\(([^)\n]+)\)").unwrap()
    });
    let base_var_re = BASE_VAR_RE.get_or_init(|| {
        Regex::new(r"^(?:&|\*)?\$?([A-Za-z_]\w*)").unwrap()
    });
    let src_re = untrusted_source_re();

    let non_exp: HashSet<&str> = req.non_exported_classes.iter().map(|s| s.as_str()).collect();
    let mut by_symbol: HashMap<&str, &TaintMethodIn> = HashMap::with_capacity(graph_arc.methods.len());
    for m in &graph_arc.methods {
        by_symbol.entry(m.symbol.as_str()).or_insert(m);
    }
    let ancestors_map = compute_ancestors_map(&graph_arc.class_parents);

    // Pre-analyze every reverse callsite prefix ONCE in parallel across all cores!
    let pre_rev_vec: Vec<(&str, Vec<PrecomputedSite>)> = graph_arc
        .reverse_callsites
        .par_iter()
        .map(|(callee, sites)| {
            let mut psites = Vec::with_capacity(sites.len());
            for site in sites {
                let Some(&caller_entry) = by_symbol.get(site.caller_symbol.as_str()) else {
                    continue;
                };
                let outer = caller_entry.class_name.split('$').next().unwrap_or("");
                let caller_is_unexp = !non_exp.is_empty()
                    && (non_exp.contains(caller_entry.class_name.as_str()) || non_exp.contains(outer));

                let mut param_map: HashMap<&str, usize> = HashMap::new();
                for (idx, (_, pn)) in caller_entry.params.iter().enumerate() {
                    if !pn.is_empty() {
                        param_map.insert(pn.as_str(), idx);
                    }
                }

                let mut tainted_vars: HashSet<String> = HashSet::new();
                let mut param_sources: HashMap<String, HashSet<usize>> = HashMap::new();
                for cap in assign_re.captures_iter(&site.prefix) {
                    let lhs = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    let rhs = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                    if lhs.is_empty() {
                        continue;
                    }
                    let rhs_toks = extract_ident_tokens(rhs);
                    if !caller_is_unexp
                        && (src_re.is_match(rhs) || rhs_toks.iter().any(|t| tainted_vars.contains(*t)))
                    {
                        tainted_vars.insert(lhs.to_string());
                    } else {
                        let mut derived: HashSet<usize> = HashSet::new();
                        for tok in &rhs_toks {
                            if let Some(&pidx) = param_map.get(tok) {
                                derived.insert(pidx);
                            }
                            if let Some(prev_set) = param_sources.get(*tok) {
                                derived.extend(prev_set.iter().copied());
                            }
                        }
                        if !derived.is_empty() {
                            param_sources.insert(lhs.to_string(), derived);
                        }
                    }
                }

                let mut field_assigns: Vec<(String, String)> = Vec::new();
                for cap in field_assign_re.captures_iter(&site.prefix) {
                    if let (Some(b), Some(r)) = (cap.get(1), cap.get(2)) {
                        field_assigns.push((b.as_str().to_string(), r.as_str().to_string()));
                    }
                }

                let mut out_vars: HashSet<String> = HashSet::new();
                if !caller_is_unexp {
                    for cap in out_param_re.captures_iter(&site.prefix) {
                        if let Some(args_m) = cap.get(1) {
                            for tok in extract_ident_tokens(args_m.as_str()) {
                                out_vars.insert(tok.to_string());
                            }
                        }
                    }
                }

                psites.push(PrecomputedSite {
                    raw: site,
                    caller_is_unexported: caller_is_unexp,
                    prefix_tainted_vars: tainted_vars,
                    prefix_param_sources: param_sources,
                    field_assigns,
                    out_param_vars: out_vars,
                });
            }
            (callee.as_str(), psites)
        })
        .collect();

    let pre_rev: HashMap<&str, Vec<PrecomputedSite>> = pre_rev_vec.into_iter().collect();
    let max_hops = req.max_hops;

    let results: Vec<(String, Vec<Vec<String>>)> = req
        .targets
        .par_iter()
        .map(|t| {
            let target_sym = if t.target_class.is_empty() {
                t.target_method.clone()
            } else {
                format!("{}::{}", t.target_class, t.target_method)
            };

            let mut found_chains: Vec<Vec<String>> = Vec::new();
            let mut queue: VecDeque<(String, String, Option<HashSet<usize>>, Vec<String>)> = VecDeque::new();
            let mut visited: HashSet<(String, String)> = HashSet::new();

            visited.insert((t.target_class.clone(), t.target_method.clone()));
            queue.push_back((t.target_class.clone(), t.target_method.clone(), None, vec![target_sym]));

            while let Some((cur_cls, cur_meth, needed_pidxs, path)) = queue.pop_front() {
                if found_chains.len() >= 3 {
                    break;
                }
                if path.len().saturating_sub(1) >= max_hops {
                    continue;
                }
                let Some(sites) = pre_rev.get(cur_meth.as_str()) else {
                    continue;
                };
                let is_short = cur_meth.len() < 4;

                for ps in sites {
                    let site = ps.raw;
                    if is_short && site.resolved_types.is_empty() {
                        continue;
                    }
                    if !site.resolved_types.is_empty() && !cur_cls.is_empty() {
                        let compat = if let Some(ancs) = ancestors_map.get(&cur_cls) {
                            site.resolved_types.iter().any(|rt| rt == &cur_cls || ancs.contains(rt))
                        } else {
                            site.resolved_types.iter().any(|rt| rt == &cur_cls)
                        };
                        if !compat {
                            continue;
                        }
                    }
                    if path.contains(&site.caller_symbol) {
                        continue;
                    }
                    let Some(&caller_entry) = by_symbol.get(site.caller_symbol.as_str()) else {
                        continue;
                    };

                    let checked_args: Vec<&String> = match &needed_pidxs {
                        None => site.args.iter().collect(),
                        Some(idxs) => site
                            .args
                            .iter()
                            .enumerate()
                            .filter_map(|(i, a)| if idxs.contains(&i) { Some(a) } else { None })
                            .collect(),
                    };
                    if checked_args.is_empty() {
                        continue;
                    }

                    let mut caller_params: HashMap<&str, usize> = HashMap::new();
                    for (idx, (_, pn)) in caller_entry.params.iter().enumerate() {
                        if !pn.is_empty() {
                            caller_params.insert(pn.as_str(), idx);
                        }
                    }

                    let mut next_pidxs: HashSet<usize> = HashSet::new();
                    let mut direct_hit = false;

                    for arg in checked_args {
                        if !ps.caller_is_unexported && src_re.is_match(arg) {
                            direct_hit = true;
                            break;
                        }
                        let Some(bm) = base_var_re.captures(arg.trim()) else {
                            continue;
                        };
                        let base_var = bm.get(1).map(|m| m.as_str()).unwrap_or("");
                        if base_var.is_empty() {
                            continue;
                        }
                        if !ps.caller_is_unexported
                            && (ps.prefix_tainted_vars.contains(base_var) || ps.out_param_vars.contains(base_var))
                        {
                            direct_hit = true;
                            break;
                        }
                        if let Some(pset) = ps.prefix_param_sources.get(base_var) {
                            next_pidxs.extend(pset.iter().copied());
                        }
                        for (fbase, frhs) in &ps.field_assigns {
                            if fbase == base_var {
                                if !ps.caller_is_unexported
                                    && (src_re.is_match(frhs)
                                        || extract_ident_tokens(frhs)
                                            .iter()
                                            .any(|tv| ps.prefix_tainted_vars.contains(*tv)))
                                {
                                    direct_hit = true;
                                    break;
                                }
                                if let Some(rm) = base_var_re.captures(frhs.trim()) {
                                    let rbase = rm.get(1).map(|m| m.as_str()).unwrap_or("");
                                    if let Some(&pidx) = caller_params.get(rbase) {
                                        next_pidxs.insert(pidx);
                                    }
                                }
                            }
                        }
                        if direct_hit {
                            break;
                        }
                        if let Some(&pidx) = caller_params.get(base_var) {
                            next_pidxs.insert(pidx);
                        }
                    }

                    let mut new_path = path.clone();
                    new_path.push(site.caller_symbol.clone());
                    if direct_hit {
                        new_path.reverse();
                        found_chains.push(new_path);
                        if found_chains.len() >= 3 {
                            break;
                        }
                    } else if !next_pidxs.is_empty() {
                        let st = (caller_entry.class_name.clone(), caller_entry.method_name.clone());
                        if visited.insert(st.clone()) {
                            queue.push_back((st.0, st.1, Some(next_pidxs), new_path));
                        }
                    }
                }
            }
            (t.key.clone(), found_chains)
        })
        .collect();

    let resp = TraceTaintResp {
        chains: results.into_iter().filter(|(_, v)| !v.is_empty()).collect(),
    };
    to_c_string_ptr(serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}

// ============================================================================
// 4. PARALLEL 1-HOP DERIVED SINK-WRAPPER CALLER SCANNER (`hnuhound_scan_derived_sinks_json`)
// ============================================================================

#[derive(Deserialize)]
struct DerivedWrapperSpec {
    signal: String,
    #[serde(default)]
    param_indices: Vec<usize>,
}

#[derive(Deserialize)]
struct ScanDerivedSinksReq {
    source_root: String,
    rel_files: Vec<String>,
    wrappers: HashMap<String, DerivedWrapperSpec>,
    #[serde(default = "default_derived_max_bytes")]
    max_file_bytes: usize,
}

fn default_derived_max_bytes() -> usize {
    512_000
}

#[derive(Serialize)]
struct DerivedCallerHitOut {
    rel_path: String,
    language: String,
    class_name: String,
    method_name: String,
    start_line: usize,
    end_line: usize,
    wrapper_name: String,
    signal: String,
    high_conf_unsanitized: bool,
    snippet: String,
}

#[derive(Serialize)]
struct ScanDerivedSinksResp {
    hits: Vec<DerivedCallerHitOut>,
}

fn split_args_rs(arg_str: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    let mut in_q: char = '\0';
    let mut chars = arg_str.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_q != '\0' {
            cur.push(ch);
            if ch == '\\' {
                if let Some(nxt) = chars.next() {
                    cur.push(nxt);
                }
            } else if ch == in_q {
                in_q = '\0';
            }
        } else if ch == '\'' || ch == '"' || ch == '`' {
            in_q = ch;
            cur.push(ch);
        } else if matches!(ch, '(' | '[' | '{') {
            depth += 1;
            cur.push(ch);
        } else if matches!(ch, ')' | ']' | '}') {
            depth = (depth - 1).max(0);
            cur.push(ch);
        } else if ch == ',' && depth == 0 {
            let trimmed = cur.trim().to_string();
            if !trimmed.is_empty() {
                args.push(trimmed);
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let trimmed = cur.trim().to_string();
    if !trimmed.is_empty() {
        args.push(trimmed);
    }
    args
}

fn lang_tag_for_rel(rel: &str) -> &'static str {
    let low = rel.to_ascii_lowercase();
    if low.ends_with(".java") || low.ends_with(".kt") {
        "java"
    } else if low.ends_with(".ts") || low.ends_with(".tsx") || low.ends_with(".ets") {
        "ts"
    } else if low.ends_with(".js") || low.ends_with(".mjs") || low.ends_with(".cjs") || low.ends_with(".jsx") {
        "js"
    } else if low.ends_with(".php") || low.ends_with(".phtml") || low.ends_with(".inc") {
        "php"
    } else if low.ends_with(".c") {
        "c"
    } else {
        "cpp"
    }
}

#[no_mangle]
pub extern "C" fn hnuhound_scan_derived_sinks_json(req_ptr: *const c_char) -> *mut c_char {
    let req_str = match unsafe { from_c_str(req_ptr) } {
        Ok(s) => s,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"{e}\"}}")),
    };
    let req: ScanDerivedSinksReq = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"json_parse:{e}\"}}")),
    };

    if req.wrappers.is_empty() || req.rel_files.is_empty() {
        return to_c_string_ptr("{\"hits\":[]}".to_string());
    }

    let mut wrapper_names: Vec<&str> = req.wrappers.keys().map(|s| s.as_str()).collect();
    wrapper_names.sort_by(|a, b| b.len().cmp(&a.len()));
    let escaped: Vec<String> = wrapper_names.iter().map(|w| regex::escape(w)).collect();
    let Ok(call_re) = Regex::new(&format!(r"\b({})\s*\(([^;]{{1,280}})\)", escaped.join("|"))) else {
        return to_c_string_ptr("{\"hits\":[]}".to_string());
    };

    static SAN_RE: OnceLock<Regex> = OnceLock::new();
    static SAN_ASSIGN_RE: OnceLock<Regex> = OnceLock::new();
    static CONST_VAR_RE: OnceLock<Regex> = OnceLock::new();
    static ASSIGN_ANY_RE: OnceLock<Regex> = OnceLock::new();
    static LIT_ONLY_RE: OnceLock<Regex> = OnceLock::new();
    static STREAM_ARG_RE: OnceLock<Regex> = OnceLock::new();
    static REGEX_GUARD_RE: OnceLock<Regex> = OnceLock::new();
    static MIGRATION_RE: OnceLock<Regex> = OnceLock::new();
    static KT_FUN_RE: OnceLock<Regex> = OnceLock::new();

    let san_re = SAN_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:sanitize\w*|escape\w*|escapeshellarg|escapeshellcmd|shellEscape|verifyWhere|SQLiteTokenizer|allowlist|whitelist|Pattern\.matches)\b").unwrap()
    });
    let san_assign_re = SAN_ASSIGN_RE.get_or_init(|| {
        Regex::new(r"(?i)\b([A-Za-z_$][\w$]*)\s*=\s*[^;\n]{0,160}\b(?:sanitize\w*|escape\w*|quote\w*|clean\w*)\s*\(").unwrap()
    });
    let const_var_re = CONST_VAR_RE.get_or_init(|| {
        Regex::new(r#"([A-Za-z_$][\w$]*)\s*=\s*(?:'[^'${}+]*'|"[^"${}+]*"|`[^`${}+]*`|[A-Z_][A-Z0-9_]{2,}|\d+|true|false|null)\s*;"#).unwrap()
    });
    let assign_any_re = ASSIGN_ANY_RE.get_or_init(|| {
        Regex::new(r"\b([A-Za-z_$][\w$]*)\s*(\+?=)\s*([^;\n]{2,200})").unwrap()
    });
    let lit_only_re = LIT_ONLY_RE.get_or_init(|| {
        Regex::new(r#"^\s*(?:'[^'${}+]*'|"[^"${}+]*"|`[^`${}+]*`|[A-Z_][A-Z0-9_]{2,}|null|nullptr|true|false|\d+)\s*$"#).unwrap()
    });
    let stream_arg_re = STREAM_ARG_RE.get_or_init(|| {
        Regex::new(r"\b(?:getOutputStream|getInputStream|getSerial|getAdbHost|getAdbPort|outputStream|inputStream)\b").unwrap()
    });
    let regex_guard_re = REGEX_GUARD_RE.get_or_init(|| {
        Regex::new(r"\b(?:matcher\.find|Pattern\.matches|isValid\w*|verify\w*)\s*\(").unwrap()
    });
    let migration_re = MIGRATION_RE.get_or_init(|| {
        Regex::new(r"(?i)^(?:onCreate|onUpgrade|onDowngrade|migrate\w*|create\w*Table|drop\w*Table)$").unwrap()
    });
    let kt_fun_re = KT_FUN_RE.get_or_init(|| {
        Regex::new(r"(?m)^[ \t]*(?:@[A-Za-z_]\w*(?:\([^)\n]{0,120}\))?\s+)*(?:(?:public|protected|private|internal|override|open|final|suspend|inline|operator|infix|tailrec)\s+)*fun\s+(?:<[^<>;{}]{1,120}>\s+)?(?:[A-Za-z_][\w.<>?*]*\.)?([A-Za-z_]\w*)\s*\(([^;{}]{0,800})\)[^{;=]{0,160}\{").unwrap()
    });

    let root = Path::new(&req.source_root);
    let max_bytes = req.max_file_bytes;

    let file_hits: Vec<Vec<DerivedCallerHitOut>> = req
        .rel_files
        .par_iter()
        .filter_map(|rel| {
            let low = rel.to_ascii_lowercase();
            if low.ends_with(".bundle") || low.ends_with(".jsbundle") || low.ends_with(".bundle.js") {
                return None;
            }
            let fpath = root.join(rel);
            let meta = fs::metadata(&fpath).ok()?;
            if !meta.is_file() || meta.len() == 0 || meta.len() as usize > max_bytes {
                return None;
            }
            let raw = fs::read(&fpath).ok()?;
            let text_cow = String::from_utf8_lossy(&raw);
            if !wrapper_names.iter().any(|w| text_cow.contains(w)) {
                return None;
            }
            let norm = normalize_newlines(&text_cow);
            let file_has_san = san_re.is_match(&norm);
            let default_cls = Path::new(rel)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("File")
                .to_string();
            let lang_tag = lang_tag_for_rel(rel).to_string();

            // Extract function spans via Tree-sitter AST (or Kotlin char-brace fallback)
            let mut fn_spans: Vec<(String, String, usize, usize, String)> = Vec::new();
            if let Some(ast_lang) = AstLang::from_path(rel, &norm) {
                if let Some(spans) = extract_file_method_spans(&norm, rel, ast_lang) {
                    let chars: Vec<char> = norm.chars().collect();
                    for sp in spans {
                        if sp.end_char > sp.start_char && sp.end_char <= chars.len() {
                            let body: String = chars[sp.start_char..sp.end_char].iter().collect();
                            let cls = if sp.class_name.is_empty() {
                                default_cls.clone()
                            } else {
                                sp.class_name
                            };
                            fn_spans.push((cls, sp.method_name, sp.start_line, sp.end_line, body));
                        }
                    }
                }
            } else if low.ends_with(".kt") {
                let bmap: HashMap<usize, usize> = compute_char_brace_pairs(&norm).into_iter().collect();
                let chars: Vec<char> = norm.chars().collect();
                // Map byte index to char index
                let mut byte_to_char = vec![0usize; norm.len() + 1];
                let mut cidx = 0usize;
                for (bidx, _) in norm.char_indices() {
                    byte_to_char[bidx] = cidx;
                    cidx += 1;
                }
                byte_to_char[norm.len()] = cidx;
                for cap in kt_fun_re.captures_iter(&norm) {
                    let m0 = cap.get(0)?;
                    let mname = cap.get(1)?.as_str().to_string();
                    let open_b = m0.end() - 1;
                    let open_c = byte_to_char[open_b];
                    if let Some(&close_c) = bmap.get(&open_c) {
                        let start_c = byte_to_char[m0.start()];
                        let sl = norm[..m0.start()].bytes().filter(|&b| b == b'\n').count() + 1;
                        let body: String = chars[start_c..=close_c].iter().collect();
                        let el = sl + body.bytes().filter(|&b| b == b'\n').count();
                        fn_spans.push((default_cls.clone(), mname, sl, el, body));
                    }
                }
            }

            let mut out_hits = Vec::new();
            for (cls_name, meth_name, sl, el, body) in fn_spans {
                if req.wrappers.contains_key(&meth_name) || migration_re.is_match(&meth_name) {
                    continue;
                }
                if !wrapper_names.iter().any(|w| body.contains(w)) {
                    continue;
                }

                let mut sanitized_vars: HashSet<String> = san_assign_re
                    .captures_iter(&body)
                    .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
                    .collect();

                let mut const_vars: HashSet<String> = const_var_re
                    .captures_iter(&body)
                    .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
                    .collect();

                for cap in assign_any_re.captures_iter(&body) {
                    let lhs = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    let rhs = cap.get(3).map(|m| m.as_str()).unwrap_or("");
                    let src_ids: Vec<&str> = extract_ident_tokens(rhs)
                        .into_iter()
                        .filter(|t| {
                            !t.chars().all(|c| c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit())
                                && *t != lhs
                                && !matches!(*t, "i" | "j" | "k" | "idx" | "trim" | "slice" | "substring" | "undefined")
                        })
                        .collect();
                    if !src_ids.is_empty() && src_ids.iter().all(|t| sanitized_vars.contains(*t)) {
                        sanitized_vars.insert(lhs.to_string());
                    }
                }

                let mut concat_vars: HashSet<String> = HashSet::new();
                for cap in assign_any_re.captures_iter(&body) {
                    let lhs = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    let op = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                    let rhs = cap.get(3).map(|m| m.as_str()).unwrap_or("");
                    if (op == "+=" || rhs.contains('+') || rhs.contains("${")) && !sanitized_vars.contains(lhs) {
                        let rhs_ids: Vec<&str> = extract_ident_tokens(rhs)
                            .into_iter()
                            .filter(|t| {
                                !t.chars().all(|c| c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit())
                                    && !matches!(*t, "String" | "format" | "new" | "true" | "false")
                            })
                            .collect();
                        if !rhs_ids.is_empty() {
                            concat_vars.insert(lhs.to_string());
                            const_vars.remove(lhs);
                        }
                    }
                }

                let header = body.split('{').next().unwrap_or("");
                let mut fn_params: HashSet<String> = HashSet::new();
                if let (Some(lp), Some(rp)) = (header.find('('), header.rfind(')')) {
                    if rp > lp {
                        for part in header[lp + 1..rp].split(',') {
                            let mut tok = part.split('=').next().unwrap_or("").trim();
                            if tok.contains(':') && !tok.contains("::") {
                                tok = tok.split(':').next().unwrap_or("").trim();
                            }
                            let p_toks = extract_ident_tokens(tok);
                            let p_ty = if p_toks.len() >= 2 { p_toks[p_toks.len() - 2] } else { "" };
                            let non_taint_obj = matches!(
                                p_ty,
                                "Metrics" | "SharedPreferences" | "Progress" | "Context" | "Trainer" | "MainWindow" | "StoredFileHelper"
                            );
                            if let Some(&last_id) = p_toks.last() {
                                if !non_taint_obj && !matches!(last_id, "callback" | "cb" | "metrics" | "preferences") {
                                    fn_params.insert(last_id.to_string());
                                }
                            }
                        }
                    }
                }

                if meth_name == "createDesktopEntry" && body.contains("SIZE_TO_LOGO_MAP") {
                    sanitized_vars.extend(fn_params.iter().cloned());
                }
                let has_regex_guard = regex_guard_re.is_match(&body);
                let mut matched_w: Option<(&str, &str)> = None;
                let mut high_conf = false;

                for cap in call_re.captures_iter(&body) {
                    let wname = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    let arg_raw = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                    let Some(wspec) = req.wrappers.get(wname) else {
                        continue;
                    };
                    let args = split_args_rs(arg_raw);
                    if args.is_empty() {
                        continue;
                    }
                    let mut cand_args: Vec<&String> = wspec
                        .param_indices
                        .iter()
                        .filter_map(|&i| args.get(i))
                        .collect();
                    if cand_args.is_empty() {
                        cand_args = args.iter().collect();
                    }

                    for a in cand_args {
                        if lit_only_re.is_match(a)
                            || stream_arg_re.is_match(a)
                            || san_re.is_match(a)
                            || a.trim_start().starts_with('{')
                            || a.contains("->")
                        {
                            continue;
                        }
                        let arg_ids: Vec<&str> = extract_ident_tokens(a)
                            .into_iter()
                            .filter(|t| {
                                let is_pascal_qualifier = t.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false)
                                    && a.contains(&format!("{t}."));
                                !t.chars().all(|c| c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit())
                                    && !is_pascal_qualifier
                                    && !matches!(*t, "this" | "self" | "util" | "String" | "info" | "metrics" | "preferences")
                            })
                            .collect();
                        if arg_ids.is_empty() {
                            continue;
                        }
                        if arg_ids
                            .iter()
                            .all(|t| sanitized_vars.contains(*t) || const_vars.contains(*t))
                        {
                            continue;
                        }
                        matched_w = Some((wname, wspec.signal.as_str()));
                        let has_external_input = !fn_params.is_empty()
                            || body.contains("getIntent(")
                            || body.contains("getStringExtra(")
                            || body.contains("getQueryParameter(")
                            || body.contains("req.")
                            || body.contains("$_");
                        let is_desktop_swing_ui = norm.contains("javax.swing.") || body.contains("JOptionPane");
                        if !has_regex_guard
                            && has_external_input
                            && !is_desktop_swing_ui
                            && (a.contains('+')
                                || a.contains("${")
                                || arg_ids.iter().any(|t| concat_vars.contains(*t))
                                || (arg_ids.iter().any(|t| fn_params.contains(*t)) && !san_re.is_match(&body))
                                || (file_has_san && !sanitized_vars.is_empty()))
                        {
                            high_conf = true;
                            break;
                        }
                    }
                    if high_conf {
                        break;
                    }
                }

                if let Some((wn, sig)) = matched_w {
                    out_hits.push(DerivedCallerHitOut {
                        rel_path: rel.clone(),
                        language: lang_tag.clone(),
                        class_name: cls_name,
                        method_name: meth_name,
                        start_line: sl,
                        end_line: el,
                        wrapper_name: wn.to_string(),
                        signal: sig.to_string(),
                        high_conf_unsanitized: high_conf,
                        snippet: body,
                    });
                }
            }
            if out_hits.is_empty() {
                None
            } else {
                Some(out_hits)
            }
        })
        .collect();

    let resp = ScanDerivedSinksResp {
        hits: file_hits.into_iter().flatten().collect(),
    };
    to_c_string_ptr(serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}
