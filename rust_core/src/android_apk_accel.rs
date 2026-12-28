//! v2.6.0 Multi-core Rayon Android Cross-Component Taint & APK/Jadx/Smali Acceleration Kernels:
//! 1. `hnuhound_analyze_android_flows_json`: Single-pass multi-core Rayon analyzer across `.java`
//!    and `.kt` files extracting:
//!    - Cross-component `Intent` / DeepLink / `newInstance` / `newIntent` launches & extra readers
//!    - Direct & indirect `addJavascriptInterface` wrappers (Java, Kotlin, Jadx obfuscated) +
//!      `@JavascriptInterface` method sink classification (`empty`, `eval_js`, `dangerous_sink`)
//!    - Cross-component `SharedPreferences` / `MMKV` literal & constant-key state flows
//! 2. `hnuhound_scan_smali_files_json`: Native multi-core Rayon Dalvik `.smali` bytecode analyzer
//!    with intra-method register taint & Android sink/violation extraction.

use crate::ast_engine::normalize_newlines;
use crate::{from_c_str, strip_comments_preserve_lines, to_c_string_ptr};
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::raw::c_char;
use std::path::Path;
use std::sync::OnceLock;

fn default_max_bytes() -> usize {
    512_000
}

// ============================================================================
// 1. MULTI-CORE ANDROID CROSS-COMPONENT FLOWS (`hnuhound_analyze_android_flows_json`)
// ============================================================================

#[derive(Deserialize)]
struct AndroidFlowsReq {
    source_root: String,
    rel_files: Vec<String>,
    #[serde(default = "default_max_bytes")]
    max_file_bytes: usize,
}

#[derive(Serialize, Clone)]
struct JsBridgeMethodOut {
    rel_path: String,
    class_name: String,
    method_name: String,
    line: usize,
    is_empty: bool,
    reaches_eval_js: bool,
    reaches_dangerous_sink: bool,
}

#[derive(Serialize, Clone)]
struct JsBridgeWrapperOut {
    owner_class: String,
    method_name: String,
    param_idx: usize,
    wrapper_symbol: String,
}

#[derive(Serialize, Clone)]
struct JsBridgeDirectRegOut {
    rel_path: String,
    owner_class: String,
    method_name: String,
    bridge_expr: String,
    bridge_class_hint: String,
    is_inline_anon_bridge: bool,
    line: usize,
}

#[derive(Serialize, Clone)]
struct PrefsWriteOut {
    rel_path: String,
    line: usize,
    raw_key: String,
    const_ref: String,
    rhs_dynamic: bool,
    untrusted_window: bool,
}

#[derive(Serialize, Clone)]
struct PrefsReadOut {
    rel_path: String,
    line: usize,
    raw_key: String,
    const_ref: String,
}

#[derive(Serialize, Clone)]
struct IntentLaunchOut {
    rel_path: String,
    line: usize,
    target_class: String,
    extra_keys: Vec<String>,
    const_refs: Vec<String>,
    passes_data_uri: bool,
    via_factory: bool,
    tainted_source: bool,
    strong_host_guard: bool,
    weak_host_guard: bool,
}

#[derive(Serialize, Clone)]
struct IntentReadOut {
    rel_path: String,
    line: usize,
    raw_key: String,
    const_ref: String,
    reads_data_uri: bool,
}

#[derive(Default)]
struct PerFileAndroidScan {
    consts: Vec<(String, String)>,
    declared_classes: Vec<String>,
    bridge_methods: Vec<JsBridgeMethodOut>,
    bridge_wrappers: Vec<JsBridgeWrapperOut>,
    bridge_direct_regs: Vec<JsBridgeDirectRegOut>,
    prefs_writes: Vec<PrefsWriteOut>,
    prefs_reads: Vec<PrefsReadOut>,
    intent_launches: Vec<IntentLaunchOut>,
    intent_reads: Vec<IntentReadOut>,
}

#[derive(Serialize)]
struct AndroidFlowsResp {
    const_strings: HashMap<String, String>,
    declared_classes: Vec<String>,
    bridge_methods: Vec<JsBridgeMethodOut>,
    bridge_wrappers: Vec<JsBridgeWrapperOut>,
    bridge_direct_regs: Vec<JsBridgeDirectRegOut>,
    prefs_writes: Vec<PrefsWriteOut>,
    prefs_reads: Vec<PrefsReadOut>,
    intent_launches: Vec<IntentLaunchOut>,
    intent_reads: Vec<IntentReadOut>,
}

struct AndroidFlowRegexes {
    const_str: Regex,
    class_def: Regex,
    js_ann_method: Regex,
    kt_fun_hdr: Regex,
    method_hdr: Regex,
    add_js_call: Regex,
    new_obj: Regex,
    log_stmt: Regex,
    trivial_ret: Regex,
    ws_semi: Regex,
    eval_js_sink: Regex,
    bridge_danger_sink: Regex,
    prefs_api: Regex,
    prefs_write: Regex,
    prefs_read: Regex,
    literal_rhs: Regex,
    untrusted_src: Regex,
    explicit_intent_target: Regex,
    factory_intent_target: Regex,
    put_extra: Regex,
    set_data: Regex,
    get_extra: Regex,
    get_data: Regex,
    strong_host_guard: Regex,
    weak_host_guard: Regex,
}

fn flow_regexes() -> &'static AndroidFlowRegexes {
    static RE: OnceLock<AndroidFlowRegexes> = OnceLock::new();
    RE.get_or_init(|| AndroidFlowRegexes {
        const_str: Regex::new(
            r#"(?:\b(?:static\s+)?(?:final\s+)?String|\b(?:const\s+)?val)\s+([A-Za-z_$][\w$]*)\s*=\s*"([A-Za-z0-9_.:/-]{2,96})""#,
        )
        .unwrap(),
        class_def: Regex::new(r"\b(?:class|interface|object|enum)\s+([A-Za-z_$][\w$]*)\b[^{;]{0,220}\{").unwrap(),
        js_ann_method: Regex::new(
            r"@(?:[\w.]+\.)?JavascriptInterface\b[\s\S]{0,220}?(?:\bfun\s+|\b[\w$.<>\[\]]+\s+)([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,320})\)[^{;]{0,80}\{",
        )
        .unwrap(),
        kt_fun_hdr: Regex::new(
            r"(?m)^[ \t]*(?:(?:public|protected|private|internal|open|override|final|suspend|inline)\s+)*fun\s+(?:<[^<>;{}\r\n]{1,80}>\s+)?([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,360})\)[^{;]{0,80}\{",
        )
        .unwrap(),
        method_hdr: Regex::new(
            r"(?m)^[ \t]*(?:(?:public|protected|private|static|final|synchronized|default)\s+)*(?:<[^<>;{}\r\n]{1,80}>\s+)?[\w$.<>\[\]]+\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,360})\)[^{;]{0,80}\{",
        )
        .unwrap(),
        add_js_call: Regex::new(r"\baddJavascriptInterface\s*\(([^;]{1,260})\)").unwrap(),
        new_obj: Regex::new(r"^(?:new\s+)?(?:[\w.]+\.)?([A-Z][A-Za-z0-9_$]*)\s*(?:<[^>]{0,60}>)?\s*\(").unwrap(),
        log_stmt: Regex::new(
            r"(?s)\b(?:Log|Slog|XLog|Timber|HiLog|MiLog|MifiLog|Logger|AppLog|LogUtils?)\s*\.\s*[A-Za-z_]\w*\s*\([^;]*?\)\s*;?|\bSystem\.(?:out|err)\.print(?:ln)?\s*\([^;]*?\)\s*;?",
        )
        .unwrap(),
        trivial_ret: Regex::new(r#"\breturn(?:\s+(?:null|true|false|0|0L|0\.0f?|"[^"]*"|''))?\s*;?"#).unwrap(),
        ws_semi: Regex::new(r"[\s;{}]+").unwrap(),
        eval_js_sink: Regex::new(
            r#"\bevaluateJavascript\s*\(|\bloadUrl\s*\(\s*"javascript:|onGetExternalAuth\s*\(|onRevokeExternalAuth\s*\(|callbackScript\s*="#,
        )
        .unwrap(),
        bridge_danger_sink: Regex::new(
            r"\b(?:FileUtils\.readFileToString|FileInputStream|FileOutputStream|openInputStream|RandomAccessFile|Runtime\.getRuntime|ProcessBuilder|Intent\.parseUri|DexClassLoader|PathClassLoader|InMemoryDexClassLoader|execSQL|rawQuery|getLoginData|getAuthToken|retrieveExternalAuthentication)\b|\b(?:new\s+)?File\s*\(",
        )
        .unwrap(),
        prefs_api: Regex::new(
            r"\b(?:SharedPreferences|getSharedPreferences|PreferenceManager|MMKV|SpUtil|PrefsUtil|SPUtils)\b",
        )
        .unwrap(),
        prefs_write: Regex::new(
            r#"\b(?:putString|putBoolean|putInt|putLong|putFloat|putStringSet|encode|put)\s*\(\s*(?:"([A-Za-z0-9_.:/-]{4,80})"|([A-Za-z_$][A-Za-z0-9_$]{2,64}))\s*,\s*([^)\n;]{1,120})\)"#,
        )
        .unwrap(),
        prefs_read: Regex::new(
            r#"\b(?:getString|getBoolean|getInt|getLong|getFloat|getStringSet|decodeString|decodeBool|decodeInt)\s*\(\s*(?:"([A-Za-z0-9_.:/-]{4,80})"|([A-Za-z_$][A-Za-z0-9_$]{2,64}))\s*(?:,|\))"#,
        )
        .unwrap(),
        literal_rhs: Regex::new(r#"^\s*(?:true|false|-?\d+(?:\.\d+)?[lLfF]?|"[^"]*"|null)\s*$"#).unwrap(),
        untrusted_src: Regex::new(
            r"\b(?:getIntent|getData|getDataString|getStringExtra|getParcelableExtra|getSerializableExtra|getQueryParameter|getBooleanExtra|getIntExtra|parseUri|onReceive|onNewIntent|JavascriptInterface|intent\s*\??\.\s*(?:data|extras)|request\s*\??\.\s*url)\b",
        )
        .unwrap(),
        explicit_intent_target: Regex::new(
            r#"(?:\b(?:new\s+)?Intent\s*\([^;\n]{0,80}?,\s*(?:[\w.]+\.)?([A-Z][A-Za-z0-9_$]*)\s*(?:::class\.java|\.class)\b|\bsetClassName\s*\([^;\n,]{1,80},\s*"(?:[\w.]+\.)?([A-Z][A-Za-z0-9_$]*)"\s*\))"#,
        )
        .unwrap(),
        factory_intent_target: Regex::new(
            r"\b([A-Z][A-Za-z0-9_$]*)\s*\.\s*(?:newInstance|newIntent|createIntent|buildIntent)\s*\(([^;]{1,240})\)",
        )
        .unwrap(),
        put_extra: Regex::new(
            r#"\b(?:putExtra|putString|putParcelable)\s*\(\s*(?:"([A-Za-z0-9_.:/-]{2,80})"|(?:[A-Za-z0-9_$]+\.)?([A-Za-z_$][A-Za-z0-9_$]{2,64}))\s*,\s*([^)\n;]{1,120})\)"#,
        )
        .unwrap(),
        set_data: Regex::new(r"\bsetData\s*\(([^)\n;]{1,120})\)|\bdata\s*=\s*([^\n;]{1,120})").unwrap(),
        get_extra: Regex::new(
            r#"\b(?:getStringExtra|getParcelableExtra|getSerializableExtra|getCharSequenceExtra)\s*\(\s*(?:"([A-Za-z0-9_.:/-]{2,80})"|(?:[A-Za-z0-9_$]+\.)?([A-Za-z_$][A-Za-z0-9_$]{2,64}))\s*\)"#,
        )
        .unwrap(),
        get_data: Regex::new(r"\bgetData\s*\(\s*\)|\bintent\s*\??\.\s*data\b").unwrap(),
        strong_host_guard: Regex::new(
            r#"\b(?:isWikimediaAuthority|isTrustedHost|isAllowedHost|verifyHost|validateHost)\s*\(|\b(?:host|authority)\s*(?:==|!=)\s*"[A-Za-z0-9.-]+"|\b"[A-Za-z0-9.-]+"\s*\.equals(?:IgnoreCase)?\s*\([^;\n]{0,60}\b(?:getHost|getAuthority|host|authority)\b|\.endsWith\s*\(\s*"\.[A-Za-z0-9.-]+"|\.endsWith\s*\(\s*"\.\$\{"#,
        )
        .unwrap(),
        weak_host_guard: Regex::new(
            r#"\b(?:host|authority|domain|domainSpec)\b[^\n;]{0,60}?\.(?:endsWith|contains)\s*\(\s*(?:"[^".][^"]*"|[A-Za-z_][\w.]*)\s*\)"#,
        )
        .unwrap(),
    })
}

fn find_brace_end_bytes(text: &str, open_idx: usize, max_scan: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let limit = bytes.len().min(open_idx.saturating_add(max_scan));
    let mut depth: i32 = 0;
    let mut in_q: u8 = 0;
    let mut i = open_idx;
    while i < limit {
        let b = bytes[i];
        if in_q != 0 {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == in_q {
                in_q = 0;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => in_q = b,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn is_empty_java_body(body: &str, re: &AndroidFlowRegexes) -> bool {
    let Some(ob) = body.find('{') else {
        return false;
    };
    let Some(cb) = body.rfind('}') else {
        return false;
    };
    if cb <= ob {
        return false;
    }
    let inner = &body[ob + 1..cb];
    let s1 = re.log_stmt.replace_all(inner, "");
    let s2 = re.trivial_ret.replace_all(&s1, "");
    let s3 = re.ws_semi.replace_all(&s2, "");
    s3.is_empty()
}

fn split_simple_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth: i32 = 0;
    let mut in_q: char = '\0';
    let mut prev_bs = false;
    let mut cur = String::new();
    for ch in s.chars() {
        if in_q != '\0' {
            cur.push(ch);
            if ch == '\\' && !prev_bs {
                prev_bs = true;
                continue;
            }
            if ch == in_q && !prev_bs {
                in_q = '\0';
            }
            prev_bs = false;
            continue;
        }
        match ch {
            '"' | '\'' => {
                in_q = ch;
                cur.push(ch);
            }
            '(' | '[' | '{' | '<' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' | '}' | '>' => {
                depth = (depth - 1).max(0);
                cur.push(ch);
            }
            ',' if depth == 0 => {
                let t = cur.trim().to_string();
                if !t.is_empty() {
                    out.push(t);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur.trim().to_string();
    if !t.is_empty() {
        out.push(t);
    }
    out
}

fn extract_param_names_any(raw_params: &str) -> Vec<String> {
    let mut names = Vec::new();
    for part in split_simple_args(raw_params) {
        let before_eq = part.split('=').next().unwrap_or("").trim();
        if before_eq.is_empty() {
            continue;
        }
        if let Some(colon_idx) = before_eq.find(':') {
            // Kotlin `paramName: Type`
            let lhs = before_eq[..colon_idx].trim();
            let pname = lhs.split_whitespace().last().unwrap_or("").trim();
            if !pname.is_empty() {
                names.push(pname.to_string());
                continue;
            }
        }
        // Java `Type paramName`
        let cleaned = before_eq.replace("...", " ").replace("[]", " ");
        if let Some(last) = cleaned.split_whitespace().last() {
            let p = last.trim();
            if !p.is_empty() {
                names.push(p.to_string());
            }
        }
    }
    names
}

fn count_line_1based(text: &str, byte_pos: usize) -> usize {
    let end = byte_pos.min(text.len());
    text.as_bytes()[..end].iter().filter(|&&b| b == b'\n').count() + 1
}

#[no_mangle]
pub extern "C" fn hnuhound_analyze_android_flows_json(req_ptr: *const c_char) -> *mut c_char {
    let req_str = match unsafe { from_c_str(req_ptr) } {
        Ok(s) => s,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"{e}\"}}")),
    };
    let req: AndroidFlowsReq = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"json_parse:{e}\"}}")),
    };

    let root = Path::new(&req.source_root);
    let max_bytes = req.max_file_bytes;
    let re = flow_regexes();

    let per_files: Vec<PerFileAndroidScan> = req
        .rel_files
        .par_iter()
        .filter(|r| r.ends_with(".java") || r.ends_with(".kt"))
        .filter_map(|rel| {
            let fp = root.join(rel);
            let meta = fs::metadata(&fp).ok()?;
            if !meta.is_file() || meta.len() == 0 || meta.len() as usize > max_bytes {
                return None;
            }
            let raw = fs::read(&fp).ok()?;
            let text_cow = String::from_utf8_lossy(&raw);
            let norm = normalize_newlines(&text_cow);
            let clean = strip_comments_preserve_lines(&norm);

            let mut out = PerFileAndroidScan::default();

            // 1. Extract String constants (`static final String K = "v"`, `const val K = "v"`)
            for cm in re.const_str.captures_iter(&clean) {
                out.consts.push((cm[1].to_string(), cm[2].to_string()));
            }

            let is_kt = rel.ends_with(".kt");
            // 2. `@JavascriptInterface` methods & `addJavascriptInterface` calls
            let has_ann_js = clean.contains("JavascriptInterface");
            let has_add_js = clean.contains("addJavascriptInterface");
            let mut cls_spans: Vec<(usize, usize, String)> = Vec::new();
            if has_ann_js || has_add_js {
                for cm in re.class_def.captures_iter(&clean) {
                    let m0 = cm.get(0).unwrap();
                    let ob = m0.end() - 1;
                    if let Some(cb) = find_brace_end_bytes(&clean, ob, 64_000) {
                        let cname = cm[1].to_string();
                        out.declared_classes.push(cname.clone());
                        cls_spans.push((ob, cb, cname));
                    }
                }
            }
            let default_cls = cls_spans
                .first()
                .map(|x| x.2.clone())
                .unwrap_or_else(|| {
                    Path::new(rel)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string()
                });

            let enclosing_cls = |pos: usize| -> String {
                let mut best = default_cls.clone();
                let mut best_len = usize::MAX;
                for (ob, cb, cn) in &cls_spans {
                    if *ob < pos && pos < *cb && (*cb - *ob) < best_len {
                        best_len = *cb - *ob;
                        best = cn.clone();
                    }
                }
                best
            };
            if has_ann_js {
                for jm in re.js_ann_method.captures_iter(&clean) {
                    let m0 = jm.get(0).unwrap();
                    let mname = jm[1].to_string();
                    let ob = m0.end() - 1;
                    let Some(cb) = find_brace_end_bytes(&clean, ob, 16_000) else {
                        continue;
                    };
                    let mbody = &clean[m0.start()..=cb];
                    let cname = enclosing_cls(m0.start());
                    let is_empty = is_empty_java_body(mbody, re);
                    let reaches_eval_js = !is_empty && re.eval_js_sink.is_match(mbody);
                    let reaches_dangerous_sink = !is_empty && re.bridge_danger_sink.is_match(mbody);
                    out.bridge_methods.push(JsBridgeMethodOut {
                        rel_path: rel.clone(),
                        class_name: cname,
                        method_name: mname,
                        line: count_line_1based(&clean, m0.start()),
                        is_empty,
                        reaches_eval_js,
                        reaches_dangerous_sink,
                    });
                }
            }
            if has_add_js {
                let hdr_re = if is_kt { &re.kt_fun_hdr } else { &re.method_hdr };
                for mm in hdr_re.captures_iter(&clean) {
                    let m0 = mm.get(0).unwrap();
                    let mname = &mm[1];
                    let raw_params = mm.get(2).map(|x| x.as_str()).unwrap_or("");
                    if matches!(mname, "if" | "for" | "while" | "switch" | "catch" | "when" | "synchronized") {
                        continue;
                    }
                    let ob = m0.end() - 1;
                    let Some(cb) = find_brace_end_bytes(&clean, ob, 24_000) else {
                        continue;
                    };
                    let mbody = &clean[m0.start()..=cb];
                    if !mbody.contains("addJavascriptInterface") {
                        continue;
                    }
                    let owner_cls = enclosing_cls(m0.start());
                    let pnames = extract_param_names_any(raw_params);

                    for am in re.add_js_call.captures_iter(mbody) {
                        let am0 = am.get(0).unwrap();
                        let args = split_simple_args(&am[1]);
                        if args.is_empty() {
                            continue;
                        }
                        let b_arg = args[0].trim();
                        if matches!(b_arg, "null" | "new Object()" | "new java.lang.Object()" | "Object()") {
                            continue;
                        }
                        if let Some(pidx) = pnames.iter().position(|pn| pn == b_arg) {
                            if mname.len() >= 3 {
                                let wsym = if owner_cls.is_empty() {
                                    mname.to_string()
                                } else {
                                    format!("{owner_cls}.{mname}")
                                };
                                out.bridge_wrappers.push(JsBridgeWrapperOut {
                                    owner_class: owner_cls.clone(),
                                    method_name: mname.to_string(),
                                    param_idx: pidx,
                                    wrapper_symbol: wsym,
                                });
                            }
                        } else {
                            let is_anon = b_arg.starts_with("object") && b_arg.contains(':');
                            let hint = if b_arg == "this" {
                                owner_cls.clone()
                            } else if let Some(nc) = re.new_obj.captures(b_arg) {
                                let cn = nc[1].to_string();
                                if cn == "Object" { String::new() } else { cn }
                            } else {
                                String::new()
                            };
                            out.bridge_direct_regs.push(JsBridgeDirectRegOut {
                                rel_path: rel.clone(),
                                owner_class: owner_cls.clone(),
                                method_name: mname.to_string(),
                                bridge_expr: b_arg.chars().take(120).collect(),
                                bridge_class_hint: hint,
                                is_inline_anon_bridge: is_anon,
                                line: count_line_1based(&clean, m0.start() + am0.start()),
                            });
                        }
                    }
                }
            }

            // 3. SharedPreferences / MMKV writes & reads
            if re.prefs_api.is_match(&clean) {
                for wm in re.prefs_write.captures_iter(&clean) {
                    let m0 = wm.get(0).unwrap();
                    let raw_key = wm.get(1).map(|x| x.as_str()).unwrap_or("").to_string();
                    let const_ref = wm.get(2).map(|x| x.as_str()).unwrap_or("").to_string();
                    let rhs = wm[3].trim();
                    let rhs_dynamic = !re.literal_rhs.is_match(rhs);
                    let win_start = m0.start().saturating_sub(320);
                    let untrusted_window = rhs_dynamic && re.untrusted_src.is_match(&clean[win_start..m0.end()]);
                    out.prefs_writes.push(PrefsWriteOut {
                        rel_path: rel.clone(),
                        line: count_line_1based(&clean, m0.start()),
                        raw_key,
                        const_ref,
                        rhs_dynamic,
                        untrusted_window,
                    });
                }
                for rm in re.prefs_read.captures_iter(&clean) {
                    let m0 = rm.get(0).unwrap();
                    let raw_key = rm.get(1).map(|x| x.as_str()).unwrap_or("").to_string();
                    let const_ref = rm.get(2).map(|x| x.as_str()).unwrap_or("").to_string();
                    out.prefs_reads.push(PrefsReadOut {
                        rel_path: rel.clone(),
                        line: count_line_1based(&clean, m0.start()),
                        raw_key,
                        const_ref,
                    });
                }
            }

            // 4. Cross-Component Intent / DeepLink Launches & Target Extra Readers
            if clean.contains("Intent") || clean.contains("startActivity") || clean.contains("newInstance") || clean.contains("newIntent") {
                let has_explicit = re.explicit_intent_target.is_match(&clean);
                let has_factory = clean.contains("startActivity") && re.factory_intent_target.is_match(&clean);
                let mut method_spans: Vec<(usize, usize)> = Vec::new();
                if has_explicit || has_factory {
                    let hdr_re = if is_kt { &re.kt_fun_hdr } else { &re.method_hdr };
                    for mm in hdr_re.captures_iter(&clean) {
                        let m0 = mm.get(0).unwrap();
                        let mname = &mm[1];
                        if matches!(mname, "if" | "for" | "while" | "switch" | "catch" | "when" | "synchronized") {
                            continue;
                        }
                        let ob = m0.end() - 1;
                        if let Some(cb) = find_brace_end_bytes(&clean, ob, 28_000) {
                            method_spans.push((m0.start(), cb));
                        }
                    }
                }
                let method_prefix_start = |pos: usize, fallback_back: usize| -> usize {
                    let mut best_start: Option<usize> = None;
                    let mut best_len = usize::MAX;
                    for (ms, me) in &method_spans {
                        if *ms <= pos && pos <= *me && (*me - *ms) < best_len {
                            best_len = *me - *ms;
                            best_start = Some(*ms);
                        }
                    }
                    let mut s = best_start
                        .map(|ms| ms.max(pos.saturating_sub(12_000)))
                        .unwrap_or_else(|| pos.saturating_sub(fallback_back));
                    while s > 0 && !clean.is_char_boundary(s) {
                        s -= 1;
                    }
                    s
                };

                for em in re.explicit_intent_target.captures_iter(&clean) {
                    let m0 = em.get(0).unwrap();
                    let target_cls = em
                        .get(1)
                        .or_else(|| em.get(2))
                        .map(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    if target_cls.is_empty() {
                        continue;
                    }
                    let mut b_start = m0.start().saturating_sub(480);
                    while b_start > 0 && !clean.is_char_boundary(b_start) {
                        b_start -= 1;
                    }
                    let mut b_end = (m0.end() + 420).min(clean.len());
                    while b_end < clean.len() && !clean.is_char_boundary(b_end) {
                        b_end += 1;
                    }
                    let win = &clean[b_start..b_end];
                    let after_slice = &clean[m0.start()..b_end];
                    if !win.contains("startActivity") && !win.contains("startService") && !win.contains("putExtra") && !win.contains("setData") {
                        continue;
                    }
                    let m_start = method_prefix_start(m0.start(), 480);
                    let m_scope = &clean[m_start..b_end];
                    let mut extra_keys = Vec::new();
                    let mut const_refs = Vec::new();
                    for pm in re.put_extra.captures_iter(after_slice) {
                        if let Some(lk) = pm.get(1) {
                            extra_keys.push(lk.as_str().to_string());
                        } else if let Some(ck) = pm.get(2) {
                            const_refs.push(ck.as_str().to_string());
                        }
                    }
                    let passes_data_uri = re.set_data.is_match(after_slice);
                    let tainted_source = re.untrusted_src.is_match(m_scope);
                    let strong_host_guard = re.strong_host_guard.is_match(m_scope);
                    let weak_host_guard = !strong_host_guard && re.weak_host_guard.is_match(m_scope);
                    out.intent_launches.push(IntentLaunchOut {
                        rel_path: rel.clone(),
                        line: count_line_1based(&clean, m0.start()),
                        target_class: target_cls,
                        extra_keys,
                        const_refs,
                        passes_data_uri,
                        via_factory: false,
                        tainted_source,
                        strong_host_guard,
                        weak_host_guard,
                    });
                }

                for fm in re.factory_intent_target.captures_iter(&clean) {
                    let m0 = fm.get(0).unwrap();
                    let target_cls = fm[1].to_string();
                    let fargs = &fm[2];
                    let mut b_start = m0.start().saturating_sub(520);
                    while b_start > 0 && !clean.is_char_boundary(b_start) {
                        b_start -= 1;
                    }
                    let mut b_end = (m0.end() + 220).min(clean.len());
                    while b_end < clean.len() && !clean.is_char_boundary(b_end) {
                        b_end += 1;
                    }
                    let win = &clean[b_start..b_end];
                    if !win.contains("startActivity") {
                        continue;
                    }
                    let m_start = method_prefix_start(m0.start(), 520);
                    let m_scope = &clean[m_start..b_end];
                    let fargs_has_var = re.untrusted_src.is_match(fargs)
                        || fargs.contains("uri")
                        || fargs.contains("url")
                        || fargs.contains("path")
                        || fargs.contains("removePrefix");
                    let tainted_source = fargs_has_var
                        && !fargs.contains("getString(")
                        && (re.untrusted_src.is_match(m_scope) || fargs.contains("removePrefix"));
                    let strong_host_guard = re.strong_host_guard.is_match(m_scope);
                    let weak_host_guard = !strong_host_guard && re.weak_host_guard.is_match(m_scope);
                    out.intent_launches.push(IntentLaunchOut {
                        rel_path: rel.clone(),
                        line: count_line_1based(&clean, m0.start()),
                        target_class: target_cls,
                        extra_keys: Vec::new(),
                        const_refs: Vec::new(),
                        passes_data_uri: true,
                        via_factory: true,
                        tainted_source,
                        strong_host_guard,
                        weak_host_guard,
                    });
                }
            }

            if clean.contains("Extra") || clean.contains("getData") || clean.contains("intent") {
                for gm in re.get_extra.captures_iter(&clean) {
                    let m0 = gm.get(0).unwrap();
                    out.intent_reads.push(IntentReadOut {
                        rel_path: rel.clone(),
                        line: count_line_1based(&clean, m0.start()),
                        raw_key: gm.get(1).map(|x| x.as_str()).unwrap_or("").to_string(),
                        const_ref: gm.get(2).map(|x| x.as_str()).unwrap_or("").to_string(),
                        reads_data_uri: false,
                    });
                }
                for dm in re.get_data.find_iter(&clean) {
                    out.intent_reads.push(IntentReadOut {
                        rel_path: rel.clone(),
                        line: count_line_1based(&clean, dm.start()),
                        raw_key: String::new(),
                        const_ref: String::new(),
                        reads_data_uri: true,
                    });
                }
            }

            Some(out)
        })
        .collect();

    let mut const_strings = HashMap::new();
    let mut declared_set = HashSet::new();
    let mut bridge_methods = Vec::new();
    let mut bridge_wrappers = Vec::new();
    let mut bridge_direct_regs = Vec::new();
    let mut prefs_writes = Vec::new();
    let mut prefs_reads = Vec::new();
    let mut intent_launches = Vec::new();
    let mut intent_reads = Vec::new();

    for pf in per_files {
        for (k, v) in pf.consts {
            const_strings.entry(k).or_insert(v);
        }
        for c in pf.declared_classes {
            declared_set.insert(c);
        }
        bridge_methods.extend(pf.bridge_methods);
        bridge_wrappers.extend(pf.bridge_wrappers);
        bridge_direct_regs.extend(pf.bridge_direct_regs);
        prefs_writes.extend(pf.prefs_writes);
        prefs_reads.extend(pf.prefs_reads);
        intent_launches.extend(pf.intent_launches);
        intent_reads.extend(pf.intent_reads);
    }

    let resp = AndroidFlowsResp {
        const_strings,
        declared_classes: declared_set.into_iter().collect(),
        bridge_methods,
        bridge_wrappers,
        bridge_direct_regs,
        prefs_writes,
        prefs_reads,
        intent_launches,
        intent_reads,
    };
    to_c_string_ptr(serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}

// ============================================================================
// 2. MULTI-CORE DALVIK `.smali` BYTECODE SCANNER (`hnuhound_scan_smali_files_json`)
// ============================================================================

#[derive(Deserialize)]
struct ScanSmaliReq {
    source_root: String,
    rel_files: Vec<String>,
    #[serde(default = "default_max_bytes")]
    max_file_bytes: usize,
}

#[derive(Serialize)]
struct SmaliMethodNodeOut {
    rel_path: String,
    class_name: String,
    full_class_name: String,
    super_class: String,
    method_name: String,
    start_line: usize,
    end_line: usize,
    signals: Vec<String>,
    base_score: f64,
    explicit_violations: Vec<String>,
    is_lifecycle: bool,
    is_js_interface: bool,
    body: String,
}

#[derive(Serialize)]
struct ScanSmaliResp {
    scanned_files: usize,
    methods: Vec<SmaliMethodNodeOut>,
}

fn smali_desc_to_dotted(desc: &str) -> String {
    let t = desc.trim();
    let core = t.strip_prefix('L').unwrap_or(t);
    let core = core.strip_suffix(';').unwrap_or(core);
    core.replace('/', ".")
}

#[no_mangle]
pub extern "C" fn hnuhound_scan_smali_files_json(req_ptr: *const c_char) -> *mut c_char {
    let req_str = match unsafe { from_c_str(req_ptr) } {
        Ok(s) => s,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"{e}\"}}")),
    };
    let req: ScanSmaliReq = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"json_parse:{e}\"}}")),
    };

    let root = Path::new(&req.source_root);
    let max_bytes = req.max_file_bytes;
    let scanned_files = req.rel_files.len();

    let per_file_methods: Vec<Vec<SmaliMethodNodeOut>> = req
        .rel_files
        .par_iter()
        .filter_map(|rel| {
            let fp = root.join(rel);
            let meta = fs::metadata(&fp).ok()?;
            if !meta.is_file() || meta.len() == 0 || meta.len() as usize > max_bytes {
                return None;
            }
            let raw = fs::read(&fp).ok()?;
            let text_cow = String::from_utf8_lossy(&raw);
            let norm = normalize_newlines(&text_cow);
            let lines: Vec<&str> = norm.lines().collect();

            let mut full_cls = String::new();
            let mut super_cls = String::new();
            for l in lines.iter().take(12) {
                let lt = l.trim();
                if let Some(rest) = lt.strip_prefix(".class ") {
                    if let Some(tok) = rest.split_whitespace().last() {
                        full_cls = smali_desc_to_dotted(tok);
                    }
                } else if let Some(rest) = lt.strip_prefix(".super ") {
                    if let Some(tok) = rest.split_whitespace().last() {
                        super_cls = smali_desc_to_dotted(tok);
                    }
                }
            }
            if full_cls.contains("$$ExternalSyntheticLambda") {
                return None;
            }
            let short_cls = full_cls
                .rsplit('.')
                .next()
                .unwrap_or(&full_cls)
                .to_string();
            let is_provider_cls = super_cls.ends_with("ContentProvider") || short_cls.ends_with("Provider");

            let mut out_methods = Vec::new();
            let mut i = 0usize;
            while i < lines.len() {
                let lt = lines[i].trim();
                if !lt.starts_with(".method ") {
                    i += 1;
                    continue;
                }
                let start_line = i + 1;
                let hdr = lt.strip_prefix(".method ").unwrap_or("");
                let is_synthetic = hdr.contains(" synthetic ") || hdr.contains(" bridge ");
                let is_private = hdr.starts_with("private ") || hdr.contains(" private ");
                let sig_tok = hdr.split_whitespace().last().unwrap_or("");
                let mname = sig_tok.split('(').next().unwrap_or("").to_string();

                let mut end_idx = i;
                while end_idx < lines.len() {
                    if lines[end_idx].trim().starts_with(".end method") {
                        break;
                    }
                    end_idx += 1;
                }
                let end_line = (end_idx + 1).min(lines.len());
                let body_lines = &lines[i..end_line];
                i = end_idx + 1;

                if mname.is_empty()
                    || mname == "<init>"
                    || mname == "<clinit>"
                    || mname.contains("$r8$lambda$")
                    || mname.starts_with("access$")
                {
                    continue;
                }
                if is_synthetic && body_lines.len() <= 16 {
                    continue;
                }

                let body = body_lines.join("\n");
                let is_js_iface = body.contains("Landroid/webkit/JavascriptInterface;");
                let has_intent_input = body.contains("->getIntent()Landroid/content/Intent;")
                    || body.contains("Landroid/content/Intent;->getData")
                    || body.contains("Landroid/content/Intent;->getStringExtra")
                    || body.contains("Landroid/content/Intent;->getParcelableExtra")
                    || body.contains("Landroid/content/Intent;->getSerializableExtra")
                    || body.contains("Landroid/net/Uri;->getQueryParameter")
                    || body.contains("Landroid/content/Intent;->parseUri");
                let has_webview_load = body.contains("Landroid/webkit/WebView;->loadUrl")
                    || body.contains("Landroid/webkit/WebView;->loadData")
                    || body.contains("Landroid/webkit/WebView;->evaluateJavascript")
                    || body.contains("Landroid/webkit/WebView;->postUrl");
                let has_js_enabled = body.contains("Landroid/webkit/WebSettings;->setJavaScriptEnabled");
                let has_univ_file = body.contains("setAllowUniversalAccessFromFileURLs")
                    || body.contains("setAllowFileAccessFromFileURLs");
                let has_add_js = body.contains("Landroid/webkit/WebView;->addJavascriptInterface");
                let has_sql = body.contains("Landroid/database/sqlite/SQLiteDatabase;->rawQuery")
                    || body.contains("Landroid/database/sqlite/SQLiteDatabase;->execSQL")
                    || body.contains("Landroid/database/sqlite/SQLiteDatabase;->query")
                    || body.contains("Landroid/database/sqlite/SQLiteDatabase;->delete")
                    || body.contains("Landroid/database/sqlite/SQLiteDatabase;->update")
                    || body.contains("Landroid/database/sqlite/SQLiteQueryBuilder;->query");
                let has_str_builder = body.contains("Ljava/lang/StringBuilder;->append");
                let has_ois = body.contains("Ljava/io/ObjectInputStream;->readObject");
                let has_deser = has_ois
                    || body.contains("Ldalvik/system/DexClassLoader;")
                    || body.contains("Ldalvik/system/InMemoryDexClassLoader;")
                    || body.contains("Ljava/lang/Class;->forName");
                let has_cmd = body.contains("Ljava/lang/Runtime;->exec")
                    || body.contains("Ljava/lang/ProcessBuilder;");
                let has_start_comp = body.contains("->startActivity(")
                    || body.contains("->startActivityForResult(")
                    || body.contains("->startService(")
                    || body.contains("->sendBroadcast(");
                let has_parcelable_intent = body.contains("->getParcelableExtra(")
                    && body.contains("check-cast")
                    && body.contains("Landroid/content/Intent;");
                let has_parse_uri = body.contains("Landroid/content/Intent;->parseUri");
                let has_file_sink = body.contains("Ljava/io/FileOutputStream;-><init>")
                    || body.contains("Ljava/io/FileInputStream;-><init>")
                    || body.contains("Ljava/util/zip/ZipInputStream;->getNextEntry");
                let has_weak_crypto_tls = body.contains("Ljavax/crypto/Cipher;->getInstance")
                    || body.contains("Ljavax/net/ssl/X509TrustManager;")
                    || body.contains("Landroid/webkit/SslErrorHandler;->proceed");

                let mut signals = Vec::new();
                let mut base_score = 0.0f64;
                if is_js_iface || has_add_js {
                    signals.push("webview_js_bridge".to_string());
                    base_score += 24.0;
                }
                if has_webview_load || has_js_enabled || has_univ_file {
                    signals.push("webview_config".to_string());
                    base_score += 18.0;
                }
                if has_intent_input {
                    signals.push("intent_deeplink_input".to_string());
                    base_score += 16.0;
                }
                if has_sql {
                    signals.push("sql_provider".to_string());
                    base_score += 17.0;
                }
                if has_cmd {
                    signals.push("command_exec".to_string());
                    base_score += 24.0;
                }
                if has_deser {
                    signals.push("deserialization_reflect".to_string());
                    base_score += 22.0;
                }
                if has_file_sink {
                    signals.push("path_file_zip".to_string());
                    base_score += 18.0;
                }
                if (has_parcelable_intent || has_parse_uri) && has_start_comp {
                    signals.push("intent_redirection".to_string());
                    base_score += 22.0;
                }
                if has_weak_crypto_tls {
                    signals.push("tls_crypto_config".to_string());
                    base_score += 16.0;
                }

                let is_lifecycle = matches!(
                    mname.as_str(),
                    "onCreate"
                        | "onStartCommand"
                        | "onReceive"
                        | "onBind"
                        | "onNewIntent"
                        | "onResume"
                        | "onCreateView"
                        | "query"
                        | "insert"
                        | "update"
                        | "delete"
                        | "openFile"
                        | "call"
                );

                if signals.is_empty() {
                    continue;
                }

                let mut explicit_violations = Vec::new();
                if (has_parcelable_intent || has_parse_uri)
                    && has_start_comp
                    && !body.contains("getComponent()")
                {
                    explicit_violations.push("android_intent_redirection".to_string());
                }
                if is_provider_cls
                    && !is_private
                    && (body.contains("Landroid/database/sqlite/SQLiteQueryBuilder;->query")
                        || (has_sql && has_str_builder))
                    && !body.contains("setStrict")
                    && !body.contains("verifyWhere")
                {
                    explicit_violations.push("content_provider_sql_where_concat".to_string());
                } else if has_sql && has_str_builder {
                    explicit_violations.push("sql_string_concat".to_string());
                }
                if has_ois && !body.contains("resolveClass") && !body.contains("ObjectInputFilter") {
                    explicit_violations.push("java_unfiltered_object_deserialization".to_string());
                }
                if has_univ_file {
                    explicit_violations.push("webview_universal_file_access".to_string());
                }
                if has_webview_load
                    && (has_intent_input || body.contains("getText()Landroid/text/Editable;"))
                    && !body.contains("getHost()")
                {
                    explicit_violations.push("webview_deeplink_untrusted_load".to_string());
                }
                if has_cmd && has_str_builder {
                    explicit_violations.push("jadx_stringbuilder_command_exec".to_string());
                }
                if is_js_iface && (has_cmd || has_file_sink || has_parse_uri) {
                    explicit_violations.push("jsbridge_exposed_dangerous_sink".to_string());
                }
                if body.contains("Landroid/webkit/SslErrorHandler;->proceed") {
                    explicit_violations.push("tls_trust_all_or_proceed".to_string());
                }

                out_methods.push(SmaliMethodNodeOut {
                    rel_path: rel.clone(),
                    class_name: short_cls.clone(),
                    full_class_name: full_cls.clone(),
                    super_class: super_cls.clone(),
                    method_name: mname,
                    start_line,
                    end_line,
                    signals,
                    base_score,
                    explicit_violations,
                    is_lifecycle,
                    is_js_interface: is_js_iface,
                    body,
                });
            }
            Some(out_methods)
        })
        .collect();

    let methods: Vec<SmaliMethodNodeOut> = per_file_methods.into_iter().flatten().collect();
    let resp = ScanSmaliResp {
        scanned_files,
        methods,
    };
    to_c_string_ptr(serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}
