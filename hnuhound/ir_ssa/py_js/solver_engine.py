"""Interprocedural Call-Graph Linking & Tarjan SCC Multi-Hop Solver (extracted from py_js_multihop.py in v3.0)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ...models import SurfaceNode
from .ir_models import *  # noqa: F401,F403
from .python_lowerer import _lower_python_file, _py_module_key_from_rel
from .js_lowerer import _lower_js_ts_file

# ---------------------------------------------------------------------------
# 3. Call-Graph Linking & Tarjan SCC Multi-Hop Fixed-Point Summary Solver
# ---------------------------------------------------------------------------

class _CallResolver:
    def __init__(self, funcs: list[_IrFunc], class_bases: dict[str, list[str]]) -> None:
        self.by_id: dict[str, _IrFunc] = {f.func_id: f for f in funcs}
        self.by_mod_and_name: dict[tuple[str, str], list[_IrFunc]] = {}
        self.by_mod_and_class_init: dict[tuple[str, str], list[_IrFunc]] = {}
        self.by_file_and_name: dict[tuple[str, str], list[_IrFunc]] = {}
        self.by_class_and_name: dict[tuple[str, str], list[_IrFunc]] = {}
        self.by_class_init: dict[str, list[_IrFunc]] = {}
        self.by_bare_name: dict[str, list[_IrFunc]] = {}
        self.class_bases = class_bases

        self.subclasses: dict[str, set[str]] = {}
        for sub_c, bases in class_bases.items():
            for b in bases:
                self.subclasses.setdefault(b, set()).add(sub_c)

        for f in funcs:
            self.by_mod_and_name.setdefault((f.module_key, f.method_name), []).append(f)
            self.by_file_and_name.setdefault((f.rel_path, f.method_name), []).append(f)
            self.by_class_and_name.setdefault((f.class_name, f.method_name), []).append(f)
            self.by_bare_name.setdefault(f.method_name, []).append(f)
            if f.method_name in {"__init__", "constructor"} or (f.is_method and f.method_name == f.class_name):
                self.by_mod_and_class_init.setdefault((f.module_key, f.class_name), []).append(f)
                self.by_class_init.setdefault(f.class_name, []).append(f)

    def _match_mod_key(self, tmod: str, candidate_mod: str) -> bool:
        if tmod == candidate_mod:
            return True
        # Handle package-root difference (`scrapyd.sqlite` vs `sqlite` when scanning `scrapyd/` directly)
        return tmod.endswith("." + candidate_mod) or candidate_mod.endswith("." + tmod)

    def resolve(self, caller: _IrFunc, call: _IrCall) -> list[_IrFunc]:
        bare = call.bare_name
        recv = call.receiver

        # 1. Direct imported function, class constructor, or CommonJS/ESM default export
        if not recv and bare in caller.imports_map:
            tmod, tsym = caller.imports_map[bare]
            target_name = bare if tsym == "*" else tsym
            hits = self.by_mod_and_name.get((tmod, target_name)) or self.by_mod_and_class_init.get((tmod, target_name))
            if not hits and tsym == "*":
                hits = self.by_mod_and_name.get((tmod, "exports")) or self.by_mod_and_name.get((tmod, "default"))
            if not hits and "." in tmod:
                short_mod = tmod.split(".", 1)[1]
                hits = (
                    self.by_mod_and_name.get((short_mod, target_name))
                    or self.by_mod_and_class_init.get((short_mod, target_name))
                )
            if hits:
                return [h for h in hits if h.language == caller.language]

        # 2. Imported module alias (`import pkg.sec as sec; sec.clean_cmd(...)` or `mod.ClassName(...)`)
        if recv and recv in caller.imports_map:
            tmod, tsym = caller.imports_map[recv]
            if tsym == "*":
                hits = self.by_mod_and_name.get((tmod, bare)) or self.by_mod_and_class_init.get((tmod, bare))
                if not hits and "." in tmod:
                    short_mod = tmod.split(".", 1)[1]
                    hits = self.by_mod_and_name.get((short_mod, bare)) or self.by_mod_and_class_init.get((short_mod, bare))
                if hits:
                    return [h for h in hits if h.language == caller.language]
            else:
                hits = self.by_class_and_name.get((tsym, bare)) or (
                    self.by_mod_and_name.get((f"{tmod}.{tsym}", bare))
                    or self.by_mod_and_class_init.get((f"{tmod}.{tsym}", bare))
                    or self.by_mod_and_name.get((tsym, bare))
                    or self.by_mod_and_class_init.get((tsym, bare))
                )
                if hits:
                    return [h for h in hits if h.language == caller.language]

        # 3. `self.m(...)` / `this.m(...)` or typed local receiver `svc.m(...)` (with CHA hierarchy!)
        if recv in {"self", "cls", "this"} or recv in caller.local_var_types or recv in self.by_class_and_name:
            base_cls = caller.class_name if recv in {"self", "cls", "this"} else caller.local_var_types.get(recv, recv)
            cand_classes = {base_cls}
            for anc in self.class_bases.get(base_cls, ()):
                cand_classes.add(anc)
            for sub in self.subclasses.get(base_cls, ()):
                cand_classes.add(sub)
            hits_m: list[_IrFunc] = []
            for cn in cand_classes:
                for h in self.by_class_and_name.get((cn, bare), ()):
                    if h.language == caller.language and h not in hits_m:
                        hits_m.append(h)
            if hits_m:
                return hits_m

        # 4. Same-file function or class constructor `ClassName(...)`
        same_file = [
            h for h in self.by_file_and_name.get((caller.rel_path, bare), ())
            if not h.is_method
        ]
        if same_file:
            return same_file
        if not recv and bare in self.by_class_init:
            inits = [h for h in self.by_class_init[bare] if h.language == caller.language]
            if len(inits) == 1 or any(h.rel_path == caller.rel_path for h in inits):
                same_inits = [h for h in inits if h.rel_path == caller.rel_path]
                return same_inits or inits

        # 5. Unique repo-wide non-generic function in the same language ecosystem
        if bare not in _GENERIC_METHOD_NAMES:
            same_eco = {"js", "ts"} if caller.language in {"js", "ts"} else {"python"}
            all_hits = [h for h in self.by_bare_name.get(bare, ()) if h.language in same_eco]
            if len(all_hits) == 1:
                return all_hits

        return []


def _seed_property_slot_in_state(
    v: str,
    defined_vars: set[str],
    const_vars: set[str],
    var_guards: dict[str, set[str]],
    *,
    param_origins: dict[str, set[int]] | None = None,
    tainted_vars: set[str] | None = None,
) -> None:
    """Lazy parent-to-child seeding: `opts.outputFunctionName` inherits initial state from `opts` without aliasing sibling `opts.localsName`."""
    if v in defined_vars or "." not in v:
        return
    parts = v.split(".")
    for k in range(len(parts) - 1, 0, -1):
        parent = ".".join(parts[:k])
        if parent in defined_vars:
            defined_vars.add(v)
            if parent in const_vars:
                const_vars.add(v)
            var_guards[v] = set(var_guards.get(parent, set()))
            if param_origins is not None:
                param_origins[v] = set(param_origins.get(parent, set()))
            if tainted_vars is not None and parent in tainted_vars:
                tainted_vars.add(v)
            return


def _phi_join_guard_maps(
    all_vars: set[str],
    d1: set[str],
    c1: set[str],
    g1: dict[str, set[str]],
    d2: set[str],
    c2: set[str],
    g2: dict[str, set[str]],
    c_join: set[str],
) -> dict[str, set[str]]:
    out_g: dict[str, set[str]] = {}
    for v in all_vars:
        if v in c_join:
            out_g[v] = {"escape", "path", "host", "auth", "proto"}
            continue
        eff1 = None if (v in c1 or v not in d1) else set(g1.get(v, set()))
        eff2 = None if (v in c2 or v not in d2) else set(g2.get(v, set()))
        if eff1 is None and eff2 is None:
            out_g[v] = {"escape", "path", "host", "auth", "proto"}
        elif eff1 is None:
            out_g[v] = eff2
        elif eff2 is None:
            out_g[v] = eff1
        else:
            out_g[v] = eff1 & eff2
    return out_g


def _solve_single_func_summary(
    fn: _IrFunc,
    resolver: _CallResolver,
    summaries: dict[str, _FuncSummary],
    ext_summaries: dict[str, dict[str, Any]],
    *,
    max_hops: int,
    ffi_native_targets: dict[str, dict[str, Any]] | None = None,
) -> _FuncSummary:
    """Compute intraprocedural symbolic taint & guard state transfer for `fn` with `_BranchStmt` phi-joins."""
    init_defined: set[str] = set(fn.params)
    if fn.vararg_name:
        init_defined.add(fn.vararg_name)
    if fn.kwarg_name:
        init_defined.add(fn.kwarg_name)
    init_origins: dict[str, set[int]] = {p: {idx} for idx, p in enumerate(fn.params)}
    init_guards: dict[str, set[str]] = {p: set(fn.entry_guards) for p in fn.params}
    init_consts: set[str] = set()
    init_concat: dict[str, bool] = {}

    has_raise = any(isinstance(s, _RaiseStmt) for s in _iter_all_stmts(fn.stmts))
    ret_guards_acc: list[set[str]] = []
    param_to_ret: set[int] = set()
    param_sinks: list[_ParamSinkFlow] = []
    seen_psink_keys: set[tuple[int, str, str]] = set()

    def _lookup_ext(call: _IrCall) -> dict[str, Any] | None:
        return ext_summaries.get(call.raw_callee) or ext_summaries.get(call.bare_name)

    def _exec_summary_stmts(
        stmt_list: list[_Stmt],
        defined_vars: set[str],
        const_vars: set[str],
        param_origins: dict[str, set[int]],
        var_guards: dict[str, set[str]],
        var_concat: dict[str, bool],
        dom_param_guards: dict[int, set[str]],
    ) -> tuple[set[str], set[str], dict[str, set[int]], dict[str, set[str]], dict[str, bool], dict[int, set[str]]]:
        nonlocal param_to_ret

        def _seed(v: str) -> None:
            _seed_property_slot_in_state(v, defined_vars, const_vars, var_guards, param_origins=param_origins)

        def _call_return_effect(call: _IrCall) -> tuple[set[int], set[str]]:
            ext = _lookup_ext(call)
            if ext is not None:
                role = ext.get("role")
                if role == "sanitizer":
                    return set(), set(ext.get("guards") or ())
                if role == "numeric_coercion":
                    return set(), {"escape", "path", "host"}

            callees = resolver.resolve(fn, call)
            all_arg_sets = [*call.arg_vars, *(kvs for kvs, _ in call.kw_args.values())]
            for avs in all_arg_sets:
                for v in avs:
                    _seed(v)
            if not callees:
                p_orig: set[int] = set()
                g_inter: set[str] | None = None
                for avs in all_arg_sets:
                    for v in avs:
                        if v in const_vars:
                            continue
                        if v in param_origins and param_origins[v]:
                            p_orig |= param_origins[v]
                            vg = var_guards.get(v, set())
                            g_inter = set(vg) if g_inter is None else (g_inter & vg)
                return p_orig, (g_inter or set())

            union_orig: set[int] = set()
            inter_san: set[str] | None = None
            for cal in callees:
                csum = summaries.get(cal.func_id)
                if csum is None:
                    inter_san = set()
                    continue
                cal_san = set(csum.return_sanitized_guards)
                for p_idx in csum.param_to_return:
                    avs, _, provided = _align_call_arg(call, cal.params, p_idx)
                    if provided:
                        for av in avs:
                            _seed(av)
                            union_orig |= param_origins.get(av, set())
                inter_san = cal_san if inter_san is None else (inter_san & cal_san)
            return union_orig, (inter_san or set())

        def _apply_validator_call(call: _IrCall, *, is_bool_pred: bool) -> None:
            ext = _lookup_ext(call)
            if ext is not None and ext.get("role") in {"validator", "sanitizer"}:
                eg = set(ext.get("guards") or ())
                for avs in call.arg_vars:
                    for av in avs:
                        _seed(av)
                        var_guards.setdefault(av, set()).update(eg)
                        if "." in av:
                            base_av = av.split(".", 1)[0]
                            _seed(base_av)
                            var_guards.setdefault(base_av, set()).update(eg)
                            for pidx in param_origins.get(base_av, ()):
                                dom_param_guards.setdefault(pidx, set()).update(eg)
                        for pidx in param_origins.get(av, ()):
                            dom_param_guards.setdefault(pidx, set()).update(eg)
                return

            callees = resolver.resolve(fn, call)
            if not callees:
                return
            max_p = max((len(c.params) for c in callees), default=len(call.arg_vars))
            for arg_i in range(max_p):
                inter_g: set[str] | None = None
                union_avs: set[str] = set()
                for cal in callees:
                    avs, _, provided = _align_call_arg(call, cal.params, arg_i)
                    if provided:
                        union_avs |= avs
                    csum = summaries.get(cal.func_id)
                    if csum is None:
                        inter_g = set()
                        break
                    gmap = csum.bool_pred_param_guards if is_bool_pred else csum.validator_param_guards
                    cg = gmap.get(arg_i, set())
                    inter_g = set(cg) if inter_g is None else (inter_g & cg)
                if inter_g and union_avs:
                    for av in union_avs:
                        _seed(av)
                        var_guards.setdefault(av, set()).update(inter_g)
                        if "." in av:
                            base_av = av.split(".", 1)[0]
                            _seed(base_av)
                            var_guards.setdefault(base_av, set()).update(inter_g)
                            for pidx in param_origins.get(base_av, ()):
                                dom_param_guards.setdefault(pidx, set()).update(inter_g)
                        for pidx in param_origins.get(av, ()):
                            dom_param_guards.setdefault(pidx, set()).update(inter_g)

        def _check_callee_param_sinks(call: _IrCall) -> None:
            ffi_meta = (ffi_native_targets or {}).get(call.raw_callee) or (ffi_native_targets or {}).get(call.bare_name)
            if ffi_meta is not None:
                for se in ffi_meta.get("sink_effects") or ():
                    s_arg = int(se["host_arg_idx"])
                    sk = str(se["sink_kind"])
                    ssig = str(se["sink_signal"])
                    req_g = str(se["required_guard"])
                    if s_arg < len(call.arg_vars):
                        if s_arg < len(call.arg_is_const) and call.arg_is_const[s_arg]:
                            continue
                        if s_arg < len(call.arg_inline_guards) and req_g in call.arg_inline_guards[s_arg]:
                            continue
                        for av in call.arg_vars[s_arg]:
                            _seed(av)
                            if av in const_vars or req_g in var_guards.get(av, set()):
                                continue
                            for pidx in param_origins.get(av, ()):
                                key = (pidx, sk, str(se["native_symbol"]))
                                if key not in seen_psink_keys:
                                    seen_psink_keys.add(key)
                                    param_sinks.append(
                                        _ParamSinkFlow(
                                            param_idx=pidx,
                                            sink_kind=sk,
                                            sink_signal=ssig,
                                            required_guard=req_g,
                                            hop_count=1,
                                            sink_func_id=fn.func_id,
                                            sink_line=int(se["sink_line"]),
                                            witness_tail=[
                                                {
                                                    "symbol": fn.symbol,
                                                    "role": "ffi_boundary_call",
                                                    "rel_path": fn.rel_path,
                                                    "line": call.line,
                                                    "detail": f"crosses FFI `{ffi_meta['uri']}` (arg {s_arg})",
                                                },
                                                {
                                                    "symbol": str(se["native_symbol"]),
                                                    "role": "sink",
                                                    "rel_path": str(se["native_rel_path"]),
                                                    "line": int(se["sink_line"]),
                                                    "detail": f"native_sink:{se['sink_api']}",
                                                },
                                            ],
                                            ffi_sink_meta=dict(se),
                                        )
                                    )
                return

            ext = _lookup_ext(call)
            if ext is not None and ext.get("role") == "sink":
                sk = str(ext.get("sink_kind") or "command_exec")
                s_arg = int(ext.get("sink_arg", 0))
                req_g = "path" if sk == "path_file_io" else ("host" if sk == "web_view_load" else "escape")
                if s_arg < len(call.arg_vars):
                    for av in call.arg_vars[s_arg]:
                        _seed(av)
                        if av in const_vars or req_g in var_guards.get(av, set()):
                            continue
                        for pidx in param_origins.get(av, ()):
                            key = (pidx, sk, fn.func_id)
                            if key not in seen_psink_keys:
                                seen_psink_keys.add(key)
                                param_sinks.append(
                                    _ParamSinkFlow(
                                        param_idx=pidx,
                                        sink_kind=sk,
                                        sink_signal=sk if sk != "sql_raw" else "sql_query",
                                        required_guard=req_g,
                                        hop_count=1,
                                        sink_func_id=fn.func_id,
                                        sink_line=call.line,
                                        witness_tail=[
                                            {
                                                "symbol": fn.symbol,
                                                "role": "sink",
                                                "rel_path": fn.rel_path,
                                                "line": call.line,
                                                "detail": f"external_sink:{call.raw_callee}",
                                            }
                                        ],
                                    )
                                )
                return

            for cal in resolver.resolve(fn, call):
                csum = summaries.get(cal.func_id)
                if csum is None:
                    continue
                for ps in csum.param_sinks:
                    if ps.hop_count + 1 > max_hops:
                        continue
                    avs, is_c, provided = _align_call_arg(call, cal.params, ps.param_idx)
                    if not provided or is_c:
                        continue
                    if ps.required_guard in _align_call_arg_inline_guards(call, cal.params, ps.param_idx):
                        continue
                    for av in avs:
                        _seed(av)
                        if av in const_vars or ps.required_guard in var_guards.get(av, set()):
                            continue
                        for pidx in param_origins.get(av, ()):
                            key = (pidx, ps.sink_kind, ps.sink_func_id)
                            if key not in seen_psink_keys:
                                seen_psink_keys.add(key)
                                step = {
                                    "symbol": fn.symbol,
                                    "role": "propagate_call",
                                    "rel_path": fn.rel_path,
                                    "line": call.line,
                                    "detail": f"calls {cal.symbol} (param {pidx} -> arg {ps.param_idx})",
                                }
                                param_sinks.append(
                                    _ParamSinkFlow(
                                        param_idx=pidx,
                                        sink_kind=ps.sink_kind,
                                        sink_signal=ps.sink_signal,
                                        required_guard=ps.required_guard,
                                        hop_count=ps.hop_count + 1,
                                        sink_func_id=ps.sink_func_id,
                                        sink_line=ps.sink_line,
                                        witness_tail=[step, *ps.witness_tail],
                                        ffi_sink_meta=ps.ffi_sink_meta,
                                    )
                                )

        for st in stmt_list:
            if isinstance(st, _BranchStmt):
                d1, c1, o1, g1, cat1, dg1 = _exec_summary_stmts(
                    st.then_stmts,
                    set(defined_vars),
                    set(const_vars),
                    {k: set(v) for k, v in param_origins.items()},
                    {k: set(v) for k, v in var_guards.items()},
                    dict(var_concat),
                    {k: set(v) for k, v in dom_param_guards.items()},
                )
                d2, c2, o2, g2, cat2, dg2 = _exec_summary_stmts(
                    st.else_stmts,
                    set(defined_vars),
                    set(const_vars),
                    {k: set(v) for k, v in param_origins.items()},
                    {k: set(v) for k, v in var_guards.items()},
                    dict(var_concat),
                    {k: set(v) for k, v in dom_param_guards.items()},
                )
                if st.then_exits and st.else_exits:
                    defined_vars, const_vars, param_origins, var_guards, var_concat, dom_param_guards = d1, c1, o1, g1, cat1, dg1
                elif st.then_exits:
                    defined_vars, const_vars, param_origins, var_guards, var_concat, dom_param_guards = d2, c2, o2, g2, cat2, dg2
                elif st.else_exits or st.idempotent_lazy_init:
                    defined_vars, const_vars, param_origins, var_guards, var_concat, dom_param_guards = d1, c1, o1, g1, cat1, dg1
                else:
                    d_join = d1 | d2
                    c_join = {
                        v for v in d_join
                        if (v in c1 or v not in d1) and (v in c2 or v not in d2) and (v in c1 or v in c2)
                    }
                    g_join = _phi_join_guard_maps(d_join, d1, c1, g1, d2, c2, g2, c_join)
                    o_join = {
                        v: (set() if v in c_join else (o1.get(v, set()) | o2.get(v, set())))
                        for v in d_join
                    }
                    cat_join = {
                        v: (False if v in c_join else (cat1.get(v, False) or cat2.get(v, False)))
                        for v in d_join
                    }
                    dg_join: dict[int, set[str]] = {}
                    for pidx in set(dg1) & set(dg2):
                        inter_dg = dg1[pidx] & dg2[pidx]
                        if inter_dg:
                            dg_join[pidx] = inter_dg
                    defined_vars, const_vars, param_origins, var_guards, var_concat, dom_param_guards = (
                        d_join, c_join, o_join, g_join, cat_join, dg_join
                    )
                continue

            if isinstance(st, _AssignStmt):
                for c in st.calls:
                    _check_callee_param_sinks(c)
                for ev in st.expr_vars:
                    _seed(ev)
                pre_consts = set(const_vars)
                defined_vars.add(st.target)
                if st.is_const or (
                    not st.source_taint and not st.calls and st.expr_vars and st.expr_vars.issubset(pre_consts)
                ):
                    const_vars.add(st.target)
                    param_origins[st.target] = set()
                    var_guards[st.target] = {"escape", "path", "host", "auth", "proto"}
                    var_concat[st.target] = False
                    continue

                const_vars.discard(st.target)
                new_orig: set[int] = set()
                carried_guards: set[str] | None = None
                has_non_const_ev = False
                call_recvs_s = {c.receiver for c in st.calls if c.receiver and c.receiver not in fn.params}
                for ev in st.expr_vars:
                    if ev in pre_consts or ev in call_recvs_s or re.fullmatch(r"[A-Z][A-Z0-9_]{1,}", ev):
                        continue
                    has_non_const_ev = True
                    if ev in param_origins and param_origins[ev]:
                        new_orig |= param_origins[ev]
                    eg = var_guards.get(ev, set())
                    carried_guards = set(eg) if carried_guards is None else (carried_guards & eg)

                call_guards: set[str] = set()
                for c in st.calls:
                    c_orig, c_san = _call_return_effect(c)
                    new_orig |= c_orig
                    call_guards |= c_san

                base_carried = (carried_guards if carried_guards is not None else set()) if has_non_const_ev else set()
                eff_g = base_carried | set(st.sanitized_guards) | call_guards
                param_origins[st.target] = new_orig
                var_guards[st.target] = eff_g
                var_concat[st.target] = st.is_dynamic_concat or any(var_concat.get(ev, False) for ev in st.expr_vars)

            elif isinstance(st, _GuardStmt):
                for gv in st.guarded_vars:
                    _seed(gv)
                    defined_vars.add(gv)
                    var_guards.setdefault(gv, set()).update(st.guards)
                    for pidx in param_origins.get(gv, ()):
                        dom_param_guards.setdefault(pidx, set()).update(st.guards)
                for gc, truthy in st.guard_calls:
                    if truthy:
                        _apply_validator_call(gc, is_bool_pred=True)

            elif isinstance(st, _CallStmt):
                _apply_validator_call(st.call, is_bool_pred=False)
                _check_callee_param_sinks(st.call)

            elif isinstance(st, _SinkStmt):
                for ic in st.inline_calls:
                    _check_callee_param_sinks(ic)
                if st.is_const_arg:
                    continue
                inline_san = set(st.inline_guards)
                for ic in st.inline_calls:
                    _, c_san = _call_return_effect(ic)
                    inline_san |= c_san
                if st.required_guard in inline_san:
                    continue

                for av in st.arg_vars:
                    _seed(av)
                    if av in const_vars or st.required_guard in var_guards.get(av, set()):
                        continue
                    if st.requires_concat_for_sql and not var_concat.get(av, False) and av not in fn.params:
                        continue
                    for pidx in param_origins.get(av, ()):
                        key = (pidx, st.sink_kind, fn.func_id)
                        if key not in seen_psink_keys:
                            seen_psink_keys.add(key)
                            param_sinks.append(
                                _ParamSinkFlow(
                                    param_idx=pidx,
                                    sink_kind=st.sink_kind,
                                    sink_signal=st.sink_signal,
                                    required_guard=st.required_guard,
                                    hop_count=0,
                                    sink_func_id=fn.func_id,
                                    sink_line=st.line,
                                    witness_tail=[
                                        {
                                            "symbol": fn.symbol,
                                            "role": "sink",
                                            "rel_path": fn.rel_path,
                                            "line": st.line,
                                            "detail": st.detail,
                                        }
                                    ],
                                )
                            )

            elif isinstance(st, _ReturnStmt):
                for rc in st.ret_calls:
                    _check_callee_param_sinks(rc)
                if st.is_const:
                    continue
                r_san = set(st.ret_guards)
                for rc in st.ret_calls:
                    c_orig, c_san = _call_return_effect(rc)
                    r_san |= c_san
                    param_to_ret |= c_orig
                non_const_rv_guards: set[str] | None = None
                has_non_const_rv = False
                for rv in st.ret_vars:
                    _seed(rv)
                    if rv in const_vars:
                        continue
                    has_non_const_rv = True
                    param_to_ret |= param_origins.get(rv, set())
                    rvg = var_guards.get(rv, set())
                    non_const_rv_guards = set(rvg) if non_const_rv_guards is None else (non_const_rv_guards & rvg)
                if has_non_const_rv:
                    r_san |= (non_const_rv_guards or set())
                ret_guards_acc.append(r_san)

        return defined_vars, const_vars, param_origins, var_guards, var_concat, dom_param_guards

    _, _, _, _, _, dom_param_guards = _exec_summary_stmts(
        fn.stmts,
        init_defined,
        init_consts,
        init_origins,
        init_guards,
        init_concat,
        {},
    )

    ret_san_final: set[str] = set()
    if ret_guards_acc:
        inter = set(ret_guards_acc[0])
        for s in ret_guards_acc[1:]:
            inter &= s
        ret_san_final = inter

    validator_guards = {k: set(v) for k, v in dom_param_guards.items() if v} if has_raise else {}
    bool_pred_guards: dict[int, set[str]] = {}
    if not has_raise and fn.params:
        if ret_san_final:
            for pidx in param_to_ret or {0}:
                if pidx < len(fn.params):
                    bool_pred_guards.setdefault(pidx, set()).update(ret_san_final)
        for pidx, dg in dom_param_guards.items():
            if dg and pidx < len(fn.params):
                bool_pred_guards.setdefault(pidx, set()).update(dg)

    return _FuncSummary(
        validator_param_guards=validator_guards,
        bool_pred_param_guards=bool_pred_guards,
        return_sanitized_guards=ret_san_final,
        param_to_return=param_to_ret,
        param_sinks=param_sinks,
    )


def _compute_constant_params_and_fields(
    funcs: list[_IrFunc],
    resolver: _CallResolver,
) -> tuple[dict[str, set[int]], dict[str, set[str]], dict[str, bool]]:
    """Compute closed-world constant formal parameters, constant class `self.<field>`s, and sandboxed class envs.

    - `const_params_by_fn[func_id]`: set of formal parameter indices proven constant across all
      intra-repo call sites (plus constant defaults when omitted) for non-entry functions/constructors.
    - `const_fields_by_cls[class_name]`: set of `"self.<field>"` attributes whose every assignment
      across all methods of `class_name` is a constant literal or proven constant parameter.
    - `sandbox_cls_env[class_name]`: True when `class_name` initializes a `self.<env>` field with
      `ImmutableSandboxedEnvironment` / `SandboxedEnvironment`.
    """
    # Collect all call sites `(caller_fn, call, callee_fn)` across the repo (including inside `_BranchStmt`)
    incoming_sites: dict[str, list[tuple[_IrFunc, _IrCall, _IrFunc]]] = {}
    for fn in funcs:
        for c in _iter_all_calls_in_stmts(fn.stmts):
            for cal in resolver.resolve(fn, c):
                incoming_sites.setdefault(cal.func_id, []).append((fn, c, cal))

    def _eval_must_const_locals(stmt_list: list[_Stmt], d_in: set[str], c_in: set[str]) -> tuple[set[str], set[str]]:
        d_cur, c_cur = set(d_in), set(c_in)
        for st in stmt_list:
            if isinstance(st, _BranchStmt):
                d1, c1 = _eval_must_const_locals(st.then_stmts, d_cur, c_cur)
                d2, c2 = _eval_must_const_locals(st.else_stmts, d_cur, c_cur)
                if st.then_exits and not st.else_exits:
                    d_cur, c_cur = d2, c2
                elif (st.else_exits or st.idempotent_lazy_init) and not st.then_exits:
                    d_cur, c_cur = d1, c1
                elif not (st.then_exits and st.else_exits):
                    d_j = d1 | d2
                    c_j = {v for v in d_j if (v in c1 or v not in d1) and (v in c2 or v not in d2) and (v in c1 or v in c2)}
                    d_cur, c_cur = d_j, c_j
            elif isinstance(st, _AssignStmt) and not st.target.startswith(("self.", "this.")):
                d_cur.add(st.target)
                if st.is_const or (not st.source_taint and not st.calls and st.expr_vars and st.expr_vars.issubset(c_cur)):
                    c_cur.add(st.target)
                else:
                    c_cur.discard(st.target)
        return d_cur, c_cur

    local_const_vars: dict[str, set[str]] = {}
    for fn in funcs:
        _, cset = _eval_must_const_locals(fn.stmts, set(fn.params), set())
        local_const_vars[fn.func_id] = cset

    # 2-round fixed-point for transitive constant parameters (e.g. `SqliteSpiderQueue.__init__` -> `JsonSqlitePriorityQueue.__init__`)
    const_params_by_fn: dict[str, set[int]] = {}
    for _ in range(3):
        updated: dict[str, set[int]] = {}
        for fn in funcs:
            if fn.is_entry or not fn.params:
                continue
            sites = incoming_sites.get(fn.func_id) or []
            is_ctor = fn.method_name in {"__init__", "constructor"}
            # Non-exported helpers require >=1 call site; constructors allow 0 call sites ONLY for params with constant defaults
            if not sites and not is_ctor:
                continue
            if not is_ctor and fn.is_exported:
                continue

            c_indices: set[int] = set()
            for p_idx in range(len(fn.params)):
                if not sites:
                    if is_ctor and p_idx in fn.param_defaults_const:
                        c_indices.add(p_idx)
                    continue
                all_sites_const = True
                for caller, call, _ in sites:
                    avs, is_c, provided = _align_call_arg(call, fn.params, p_idx)
                    if not provided:
                        if p_idx not in fn.param_defaults_const:
                            all_sites_const = False
                            break
                        continue
                    if is_c:
                        continue
                    # Check if argument references exclusively constant locals or proven-constant caller params
                    caller_c_locals = local_const_vars.get(caller.func_id, set())
                    caller_c_params = {
                        caller.params[i]
                        for i in const_params_by_fn.get(caller.func_id, set())
                        if i < len(caller.params)
                    }
                    if avs and avs.issubset(caller_c_locals | caller_c_params):
                        continue
                    all_sites_const = False
                    break
                if all_sites_const:
                    c_indices.add(p_idx)
            if c_indices:
                updated[fn.func_id] = c_indices
        const_params_by_fn = updated

    # Class-level `self.<field>` constant & SandboxedEnvironment provenance
    field_writes_by_cls: dict[str, dict[str, list[tuple[_IrFunc, _AssignStmt]]]] = {}
    sandbox_cls_env: dict[str, bool] = {}
    for fn in funcs:
        if not fn.is_method or not fn.class_name:
            continue
        if fn.sandboxed_self_fields:
            sandbox_cls_env[fn.class_name] = True
        for st in _iter_all_stmts(fn.stmts):
            if isinstance(st, _AssignStmt) and st.target.startswith(("self.", "this.")):
                field_writes_by_cls.setdefault(fn.class_name, {}).setdefault(st.target, []).append((fn, st))

    const_fields_by_cls: dict[str, set[str]] = {}
    for cls_name, fmap in field_writes_by_cls.items():
        cfields: set[str] = set()
        for ftarget, writes in fmap.items():
            all_w_const = True
            for writer_fn, wst in writes:
                if wst.source_taint or wst.calls:
                    all_w_const = False
                    break
                if wst.is_const:
                    continue
                writer_c_locals = local_const_vars.get(writer_fn.func_id, set())
                writer_c_params = {
                    writer_fn.params[i]
                    for i in const_params_by_fn.get(writer_fn.func_id, set())
                    if i < len(writer_fn.params)
                }
                if wst.expr_vars and wst.expr_vars.issubset(writer_c_locals | writer_c_params):
                    continue
                all_w_const = False
                break
            if all_w_const:
                cfields.add(ftarget)
        if cfields:
            const_fields_by_cls[cls_name] = cfields

    return const_params_by_fn, const_fields_by_cls, sandbox_cls_env


def _has_verified_js_spawn_args_guard(raw_js_by_rel: dict[str, str]) -> bool:
    """Namelessly verify whether a JS/TS repo wires a complete `'spawn.args'` CWE-88 guard plugin before `spawn(...)`.

    Requires 3 interprocedural links:
      1. A module defines a `'spawn.args'` plugin (`type: 'spawn.args'`) whose body/helpers throw on BOTH
         config-switch protocol overrides (`'-c'` + `protocol...allow`) AND pack/exec flags (`upload...pack`).
      2. Another module registers that exported plugin factory via `.add(<factory>(...))`.
      3. The `spawn(...)` executor module runs `.exec('spawn.args', ...)` before `spawn(...)`.
    """
    if not raw_js_by_rel:
        return False

    guard_factories: set[str] = set()
    has_spawn_args_exec_before_spawn = False

    for _rel, txt in raw_js_by_rel.items():
        if re.search(r"\.exec\s*\(\s*['\"]spawn\.args['\"]", txt) and re.search(r"\bspawn\s*\(", txt):
            has_spawn_args_exec_before_spawn = True

        if re.search(r"type\s*:\s*['\"]spawn\.args['\"]", txt) and "throw " in txt:
            has_cfg_block = bool(re.search(r"['\"]-c['\"]", txt) and re.search(r"protocol[^;\n]{0,40}allow", txt))
            has_pack_block = bool(re.search(r"upload[^;\n]{0,30}pack", txt))
            if has_cfg_block and has_pack_block:
                for m_exp in re.finditer(r"\bexport\s+(?:function|const)\s+([A-Za-z_$][\w$]*)\b", txt):
                    guard_factories.add(m_exp.group(1))

    if not (guard_factories and has_spawn_args_exec_before_spawn):
        return False

    for _rel, txt in raw_js_by_rel.items():
        for fac in guard_factories:
            if re.search(rf"\.add\s*\(\s*{re.escape(fac)}\s*\(", txt):
                return True
    return False


def _evaluate_entry_and_disproofs(
    funcs: list[_IrFunc],
    resolver: _CallResolver,
    summaries: dict[str, _FuncSummary],
    ext_summaries: dict[str, dict[str, Any]],
    *,
    max_hops: int,
    js_spawn_args_guarded: bool = False,
    ffi_native_targets: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], Counter[str]]:
    """Evaluate active entry/source -> multi-hop sink findings, verified guards, and SSA constant disproofs."""
    findings: list[dict[str, Any]] = []
    verified_guards_out: list[dict[str, Any]] = []
    const_disproofs_out: list[dict[str, Any]] = []
    unresolved_ext_hits: Counter[str] = Counter()
    seen_finding_keys: set[tuple[str, str, str, int]] = set()

    const_params_by_fn, const_fields_by_cls, sandbox_cls_env = _compute_constant_params_and_fields(
        funcs, resolver
    )

    incoming_calls_count: Counter[str] = Counter()
    incoming_all_const: dict[str, bool] = {}
    incoming_common_guards: dict[str, set[str] | None] = {}

    raw_slot_classes: set[str] = {f.class_name for f in funcs if f.has_own_pure_slots and f.class_name}
    all_repo_classes: set[str] = {f.class_name for f in funcs if f.is_method and f.class_name}

    def _is_sound_pure_slots_class(cn: str, seen: set[str] | None = None) -> bool:
        if cn not in raw_slot_classes:
            return False
        vis = set(seen or ())
        if cn in vis:
            return True
        vis.add(cn)
        for anc in resolver.class_bases.get(cn, ()):
            if anc in all_repo_classes and not _is_sound_pure_slots_class(anc, vis):
                return False
        return True

    pure_slots_classes: set[str] = {cn for cn in raw_slot_classes if _is_sound_pure_slots_class(cn)}
    direct_call_sites: dict[str, list[tuple[_IrFunc, _IrCall]]] = {}
    non_const_call_adj: dict[str, set[str]] = {}

    for caller_fn in funcs:
        # Compute caller-local variables carrying external/parameter/field provenance (excluding pure OS/env enumeration locals)
        ext_prov: set[str] = set(caller_fn.params)
        if caller_fn.vararg_name:
            ext_prov.add(caller_fn.vararg_name)
        if caller_fn.kwarg_name:
            ext_prov.add(caller_fn.kwarg_name)
        caller_c_fields = const_fields_by_cls.get(caller_fn.class_name, set()) if caller_fn.is_method else set()
        for _ in range(2):
            for ast_s in _iter_all_stmts(caller_fn.stmts):
                if isinstance(ast_s, _AssignStmt) and not ast_s.is_const:
                    has_field_ev = any(
                        ev.startswith(("self.", "this.")) and ev not in caller_c_fields
                        for ev in ast_s.expr_vars
                    )
                    has_prov_ev = any(
                        ev in ext_prov or ev.split(".", 1)[0] in ext_prov
                        for ev in ast_s.expr_vars
                    )
                    has_prov_call = any(
                        any((av in ext_prov or av.split(".", 1)[0] in ext_prov) for avs in ac.arg_vars for av in avs)
                        or any((av in ext_prov or av.split(".", 1)[0] in ext_prov) for kvs, _ in ac.kw_args.values() for av in kvs)
                        for ac in ast_s.calls
                    )
                    if ast_s.source_taint or has_field_ev or has_prov_ev or has_prov_call:
                        ext_prov.add(ast_s.target)
                        if "." in ast_s.target:
                            ext_prov.add(ast_s.target.split(".", 1)[0])

        for cc in _iter_all_calls_in_stmts(caller_fn.stmts):
            pos_c_pre = all(cc.arg_is_const) if cc.arg_is_const else True
            kw_c_pre = all(kc for _, kc in cc.kw_args.values()) if cc.kw_args else True
            is_all_const_call = (bool(cc.arg_is_const) or bool(cc.kw_args)) and pos_c_pre and kw_c_pre
            has_prov_arg = (
                (cc.receiver in {"self", "cls", "this"} or cc.receiver in ext_prov)
                or any(
                    not (idx_a < len(cc.arg_is_const) and cc.arg_is_const[idx_a])
                    and any(
                        av in ext_prov
                        or av.split(".", 1)[0] in ext_prov
                        or (av.startswith(("self.", "this.")) and av not in caller_c_fields)
                        for av in avs
                    )
                    for idx_a, avs in enumerate(cc.arg_vars)
                )
                or any(
                    not kc
                    and any(
                        av in ext_prov
                        or av.split(".", 1)[0] in ext_prov
                        or (av.startswith(("self.", "this.")) and av not in caller_c_fields)
                        for av in kvs
                    )
                    for kvs, kc in cc.kw_args.values()
                )
            )
            for cal_fn in resolver.resolve(caller_fn, cc):
                direct_call_sites.setdefault(cal_fn.func_id, []).append((caller_fn, cc))
                if not is_all_const_call and has_prov_arg:
                    non_const_call_adj.setdefault(caller_fn.func_id, set()).add(cal_fn.func_id)

    # Transitive Public Reachability Closure (Pulse-X MANIFEST vs LATENT boundary)
    public_reachable: set[str] = {f.func_id for f in funcs if f.is_entry or f.is_exported}
    bfs_queue = list(public_reachable)
    while bfs_queue:
        cur_fid = bfs_queue.pop()
        for nxt_fid in non_const_call_adj.get(cur_fid, ()):
            if nxt_fid not in public_reachable:
                public_reachable.add(nxt_fid)
                bfs_queue.append(nxt_fid)

    for fn in funcs:
        tainted_vars: set[str] = {
            fn.params[idx] for idx in fn.tainted_entry_params if idx < len(fn.params)
        }
        var_guards: dict[str, set[str]] = {p: set(fn.entry_guards) for p in fn.params}
        if fn.vararg_name:
            var_guards.setdefault(fn.vararg_name, set(fn.entry_guards))
        if fn.kwarg_name:
            var_guards.setdefault(fn.kwarg_name, set(fn.entry_guards))
        derived_from_vars: dict[str, set[str]] = {}
        var_const_overwritten: set[str] = set()
        var_ever_tainted: set[str] = set(tainted_vars)
        var_concat: dict[str, bool] = {}
        fn_verified_guards: set[str] = set(fn.entry_guards)

        # Seed proven closed-world constant parameters & constant class fields
        for c_pidx in const_params_by_fn.get(fn.func_id, set()):
            if c_pidx < len(fn.params):
                pname = fn.params[c_pidx]
                var_const_overwritten.add(pname)
                var_guards[pname] = {"escape", "path", "host", "auth", "proto"}
                fn_verified_guards.add(f"param_const:{pname}")
        if fn.is_method and fn.class_name:
            for cfield in const_fields_by_cls.get(fn.class_name, set()):
                var_const_overwritten.add(cfield)
                var_guards[cfield] = {"escape", "path", "host", "auth", "proto"}
                fn_verified_guards.add(f"field_const:{cfield}")
            if sandbox_cls_env.get(fn.class_name):
                fn_verified_guards.add("ssti_sandbox")

        had_sink_stmt = False
        all_sinks_const_overwritten = True
        unguarded_sink_domains: set[str] = set()

        def _lookup_ext(call: _IrCall) -> dict[str, Any] | None:
            return ext_summaries.get(call.raw_callee) or ext_summaries.get(call.bare_name)

        def _record_call_to_callees(call: _IrCall) -> tuple[bool, set[str]]:
            ffi_meta = (ffi_native_targets or {}).get(call.raw_callee) or (ffi_native_targets or {}).get(call.bare_name)
            if ffi_meta is not None:
                if fn.func_id in public_reachable and (fn.is_entry or fn.is_exported):
                    for se in ffi_meta.get("sink_effects") or ():
                        s_arg = int(se["host_arg_idx"])
                        sk = str(se["sink_kind"])
                        ssig = str(se["sink_signal"])
                        req_g = str(se["required_guard"])
                        if s_arg < len(call.arg_vars):
                            if s_arg < len(call.arg_is_const) and call.arg_is_const[s_arg]:
                                continue
                            if s_arg < len(call.arg_inline_guards) and req_g in call.arg_inline_guards[s_arg]:
                                fn_verified_guards.add(req_g)
                                continue
                            for tav in (call.arg_vars[s_arg] & tainted_vars):
                                if tav in var_const_overwritten or req_g in var_guards.get(tav, set()):
                                    fn_verified_guards.add(req_g)
                                    continue
                                fkey = (fn.func_id, str(se["native_symbol"]), sk, int(se["sink_line"]))
                                if fkey in seen_finding_keys:
                                    continue
                                seen_finding_keys.add(fkey)
                                findings.append(
                                    {
                                        "violation_kind": "ir_ssa_ffi_taint_to_sink",
                                        "sink_kind": sk,
                                        "sink_signal": ssig,
                                        "hop_count": 1,
                                        "crosses_jni": False,
                                        "entry_rel_path": fn.rel_path,
                                        "entry_symbol": fn.symbol,
                                        "entry_class": fn.class_name,
                                        "entry_method": fn.method_name,
                                        "entry_start_line": fn.start_line,
                                        "entry_end_line": fn.end_line,
                                        "entry_language": fn.language,
                                        "sink_rel_path": str(se["native_rel_path"]),
                                        "sink_symbol": str(se["native_symbol"]),
                                        "sink_class": str(se["native_class"]),
                                        "sink_method": str(se["native_method"]),
                                        "sink_start_line": int(se["native_start_line"]),
                                        "sink_end_line": int(se["native_end_line"]),
                                        "sink_line": int(se["sink_line"]),
                                        "sink_language": str(se["native_language"]),
                                        "guard_note": f"unguarded_ffi_{ffi_meta['protocol']}_{req_g}_1hop",
                                        "witness_chain": [
                                            {
                                                "symbol": fn.symbol,
                                                "role": "entry_source",
                                                "rel_path": fn.rel_path,
                                                "line": call.line,
                                                "detail": f"tainted '{tav}' crosses FFI `{ffi_meta['uri']}` (arg {s_arg})",
                                            },
                                            {
                                                "symbol": str(se["native_symbol"]),
                                                "role": "sink",
                                                "rel_path": str(se["native_rel_path"]),
                                                "line": int(se["sink_line"]),
                                                "detail": f"native_sink:{se['sink_api']}",
                                            },
                                        ],
                                    }
                                )
                return False, set()

            ext = _lookup_ext(call)
            if ext is not None:
                role = ext.get("role")
                if role == "sanitizer":
                    eg = set(ext.get("guards") or ())
                    fn_verified_guards.update(eg)
                    return False, eg
                if role == "numeric_coercion":
                    eg = {"escape", "path", "host"}
                    fn_verified_guards.update(eg)
                    return False, eg

            callees = resolver.resolve(fn, call)
            all_call_var_sets = [*call.arg_vars, *(kvs for kvs, _ in call.kw_args.values())]
            if not callees:
                if any(av & tainted_vars for av in all_call_var_sets):
                    unresolved_ext_hits[call.raw_callee] += 1
                any_t = any(av & tainted_vars for av in all_call_var_sets)
                g_int: set[str] | None = None
                for av in all_call_var_sets:
                    for v in av & tainted_vars:
                        vg = var_guards.get(v, set())
                        g_int = set(vg) if g_int is None else (g_int & vg)
                return any_t, (g_int or set())

            ret_tainted = False
            inter_san: set[str] | None = None

            for cal in callees:
                incoming_calls_count[cal.func_id] += 1
                pos_c = all(call.arg_is_const) if call.arg_is_const else True
                kw_c = all(kc for _, kc in call.kw_args.values()) if call.kw_args else True
                all_args_c = (bool(call.arg_is_const) or bool(call.kw_args)) and pos_c and kw_c
                incoming_all_const[cal.func_id] = incoming_all_const.get(cal.func_id, True) and all_args_c

                call_arg_guards: set[str] = set()
                for idx_a, avs in enumerate(call.arg_vars):
                    if idx_a < len(call.arg_is_const) and call.arg_is_const[idx_a]:
                        call_arg_guards |= {"escape", "path", "host"}
                    else:
                        for av in avs:
                            call_arg_guards |= var_guards.get(av, set())
                prev_cg = incoming_common_guards.get(cal.func_id, None)
                incoming_common_guards[cal.func_id] = (
                    set(call_arg_guards) if (cal.func_id not in incoming_common_guards or prev_cg is None) else (prev_cg & call_arg_guards)
                )

                csum = summaries.get(cal.func_id)
                if csum is None:
                    inter_san = set()
                    continue
                if csum.return_sanitized_guards:
                    fn_verified_guards.update(csum.return_sanitized_guards)
                inter_san = (
                    set(csum.return_sanitized_guards)
                    if inter_san is None
                    else (inter_san & csum.return_sanitized_guards)
                )
                for p_idx in csum.param_to_return:
                    avs, _, provided = _align_call_arg(call, cal.params, p_idx)
                    if provided and (avs & tainted_vars):
                        ret_tainted = True

                for ps in csum.param_sinks:
                    if ps.hop_count + 1 > max_hops:
                        continue
                    avs, is_c, provided = _align_call_arg(call, cal.params, ps.param_idx)
                    if not provided or is_c:
                        continue
                    if ps.required_guard in _align_call_arg_inline_guards(call, cal.params, ps.param_idx):
                        continue
                    tainted_args_here = avs & tainted_vars
                    for tav in tainted_args_here:
                        if ps.required_guard in var_guards.get(tav, set()):
                            fn_verified_guards.add(ps.required_guard)
                            continue
                        if not (fn.is_entry or fn.is_exported) or fn.func_id not in public_reachable:
                            continue
                        sink_fn = resolver.by_id.get(ps.sink_func_id, cal)
                        total_hops = ps.hop_count + 1
                        fmeta = ps.ffi_sink_meta
                        s_id_key = str(fmeta["native_symbol"]) if fmeta else sink_fn.func_id
                        fkey = (fn.func_id, s_id_key, ps.sink_kind, ps.sink_line)
                        if fkey in seen_finding_keys:
                            continue
                        seen_finding_keys.add(fkey)
                        entry_step = {
                            "symbol": fn.symbol,
                            "role": "entry_source",
                            "rel_path": fn.rel_path,
                            "line": call.line,
                            "detail": f"tainted '{tav}' passed to {cal.symbol} (arg {ps.param_idx})",
                        }
                        findings.append(
                            {
                                "violation_kind": "ir_ssa_ffi_taint_to_sink" if fmeta else "ir_ssa_multihop_taint_to_sink",
                                "sink_kind": ps.sink_kind,
                                "sink_signal": ps.sink_signal,
                                "hop_count": total_hops,
                                "crosses_jni": False,
                                "entry_rel_path": fn.rel_path,
                                "entry_symbol": fn.symbol,
                                "entry_class": fn.class_name,
                                "entry_method": fn.method_name,
                                "entry_start_line": fn.start_line,
                                "entry_end_line": fn.end_line,
                                "entry_language": fn.language,
                                "sink_rel_path": str(fmeta["native_rel_path"]) if fmeta else sink_fn.rel_path,
                                "sink_symbol": str(fmeta["native_symbol"]) if fmeta else sink_fn.symbol,
                                "sink_class": str(fmeta["native_class"]) if fmeta else sink_fn.class_name,
                                "sink_method": str(fmeta["native_method"]) if fmeta else sink_fn.method_name,
                                "sink_start_line": int(fmeta["native_start_line"]) if fmeta else sink_fn.start_line,
                                "sink_end_line": int(fmeta["native_end_line"]) if fmeta else sink_fn.end_line,
                                "sink_line": ps.sink_line,
                                "sink_language": str(fmeta["native_language"]) if fmeta else sink_fn.language,
                                "guard_note": f"unguarded_{ps.required_guard}_{total_hops}hop",
                                "witness_chain": [entry_step, *ps.witness_tail],
                            }
                        )

            return ret_tainted, (inter_san or set())

        def _apply_guard_call(call: _IrCall, *, is_bool_pred: bool) -> None:
            ext = _lookup_ext(call)
            if ext is not None and ext.get("role") in {"validator", "sanitizer"}:
                eg = set(ext.get("guards") or ())
                for avs in call.arg_vars:
                    for av in avs:
                        var_guards.setdefault(av, set()).update(eg)
                fn_verified_guards.update(eg)
                return

            callees = resolver.resolve(fn, call)
            if not callees:
                if any(av & tainted_vars for av in call.arg_vars):
                    unresolved_ext_hits[call.raw_callee] += 1
                return
            max_p = max((len(c.params) for c in callees), default=len(call.arg_vars))
            for arg_i in range(max_p):
                inter_g: set[str] | None = None
                union_avs: set[str] = set()
                for cal in callees:
                    avs, _, provided = _align_call_arg(call, cal.params, arg_i)
                    if provided:
                        union_avs |= avs
                    csum = summaries.get(cal.func_id)
                    if csum is None:
                        inter_g = set()
                        break
                    gmap = csum.bool_pred_param_guards if is_bool_pred else csum.validator_param_guards
                    cg = gmap.get(arg_i, set())
                    inter_g = set(cg) if inter_g is None else (inter_g & cg)
                if inter_g:
                    for av in list(union_avs):
                        defined_vars.add(av)
                        var_guards.setdefault(av, set()).update(inter_g)
                        # Propagate element-wise loop validation `for ref in args: validate(ref)` to `args`
                        coll = fn.elem_to_collection.get(av)
                        if coll:
                            defined_vars.add(coll)
                            var_guards.setdefault(coll, set()).update(inter_g)
                        # Propagate to local variables derived earlier from `av` (e.g. `multi = shlex.split(...multi_options...)`)
                        for dv, dsrcs in derived_from_vars.items():
                            if av in dsrcs:
                                var_guards.setdefault(dv, set()).update(inter_g)
                    fn_verified_guards.update(inter_g)

        defined_vars: set[str] = set(fn.params) | set(var_const_overwritten) | set(tainted_vars)
        if fn.vararg_name:
            defined_vars.add(fn.vararg_name)
        if fn.kwarg_name:
            defined_vars.add(fn.kwarg_name)
        had_unguarded_code_eval = False

        def _exec_eval_stmts(
            stmt_list: list[_Stmt],
            cur_defined: set[str],
            cur_consts: set[str],
            cur_tainted: set[str],
            cur_guards: dict[str, set[str]],
            cur_concat: dict[str, bool],
        ) -> tuple[set[str], set[str], set[str], dict[str, set[str]], dict[str, bool]]:
            nonlocal defined_vars, tainted_vars, var_guards, var_const_overwritten, var_concat
            nonlocal had_sink_stmt, all_sinks_const_overwritten, had_unguarded_code_eval

            def _sync_closures() -> None:
                nonlocal defined_vars, tainted_vars, var_guards, var_const_overwritten, var_concat
                defined_vars = cur_defined
                tainted_vars = cur_tainted
                var_guards = cur_guards
                var_const_overwritten = cur_consts
                var_concat = cur_concat

            def _seed_ev(v: str) -> None:
                _seed_property_slot_in_state(
                    v, cur_defined, cur_consts, cur_guards, tainted_vars=cur_tainted
                )

            _sync_closures()
            for st in stmt_list:
                if isinstance(st, _BranchStmt):
                    d1, c1, t1, g1, cat1 = _exec_eval_stmts(
                        st.then_stmts,
                        set(cur_defined),
                        set(cur_consts),
                        set(cur_tainted),
                        {k: set(v) for k, v in cur_guards.items()},
                        dict(cur_concat),
                    )
                    d2, c2, t2, g2, cat2 = _exec_eval_stmts(
                        st.else_stmts,
                        set(cur_defined),
                        set(cur_consts),
                        set(cur_tainted),
                        {k: set(v) for k, v in cur_guards.items()},
                        dict(cur_concat),
                    )
                    if st.then_exits and st.else_exits:
                        cur_defined, cur_consts, cur_tainted, cur_guards, cur_concat = d1, c1, t1, g1, cat1
                    elif st.then_exits:
                        cur_defined, cur_consts, cur_tainted, cur_guards, cur_concat = d2, c2, t2, g2, cat2
                    elif st.else_exits or st.idempotent_lazy_init:
                        cur_defined, cur_consts, cur_tainted, cur_guards, cur_concat = d1, c1, t1, g1, cat1
                    else:
                        d_j = d1 | d2
                        c_j = {
                            v for v in d_j
                            if (v in c1 or v not in d1) and (v in c2 or v not in d2) and (v in c1 or v in c2)
                        }
                        t_j = (t1 | t2) - c_j
                        g_j = _phi_join_guard_maps(d_j, d1, c1, g1, d2, c2, g2, c_j)
                        if st.else_stmts and all(isinstance(es, _AssignStmt) and es.is_const for es in st.else_stmts):
                            for es in st.else_stmts:
                                if isinstance(es, _AssignStmt) and es.target in fn.elem_to_collection:
                                    coll_e = fn.elem_to_collection[es.target]
                                    if coll_e in g1:
                                        g_j[coll_e] = set(g_j.get(coll_e, set())) | (g1[coll_e] - cur_guards.get(coll_e, set()))
                        cat_j = {
                            v: (False if v in c_j else (cat1.get(v, False) or cat2.get(v, False)))
                            for v in d_j
                        }
                        cur_defined, cur_consts, cur_tainted, cur_guards, cur_concat = d_j, c_j, t_j, g_j, cat_j
                    _sync_closures()
                    continue

                if isinstance(st, _AssignStmt):
                    for ev in st.expr_vars:
                        _seed_ev(ev)
                    for c in st.calls:
                        for avs in c.arg_vars:
                            for av in avs:
                                _seed_ev(av)
                        for kvs, _ in c.kw_args.values():
                            for av in kvs:
                                _seed_ev(av)
                    _sync_closures()
                    call_tainted = False
                    call_san: set[str] = set()
                    for c in st.calls:
                        ct, cs = _record_call_to_callees(c)
                        call_tainted = call_tainted or ct
                        call_san |= cs

                    pre_consts_ev = set(cur_consts)
                    cur_defined.add(st.target)
                    if st.is_const:
                        cur_consts.add(st.target)
                        cur_tainted.discard(st.target)
                        cur_guards[st.target] = {"escape", "path", "host", "auth", "proto"}
                        cur_concat[st.target] = False
                        _sync_closures()
                        continue

                    if (
                        not st.source_taint
                        and not st.calls
                        and st.expr_vars
                        and st.expr_vars.issubset(pre_consts_ev)
                        and not (st.expr_vars & cur_tainted)
                    ):
                        cur_consts.add(st.target)
                        cur_tainted.discard(st.target)
                        cur_guards[st.target] = {"escape", "path", "host", "auth", "proto"}
                        cur_concat[st.target] = False
                        _sync_closures()
                        continue

                    cur_consts.discard(st.target)
                    is_t = st.source_taint or call_tainted or bool(st.expr_vars & cur_tainted)
                    if is_t:
                        cur_tainted.add(st.target)
                        var_ever_tainted.add(st.target)
                    else:
                        cur_tainted.discard(st.target)

                    if st.expr_vars:
                        derived_from_vars[st.target] = set(st.expr_vars)

                    # Sound guard intersection over ALL non-constant value operands!
                    carried_non_const: set[str] | None = None
                    has_non_const_ev = False
                    call_recvs_e = {c.receiver for c in st.calls if c.receiver and c.receiver not in fn.params}
                    for ev in st.expr_vars:
                        if ev in pre_consts_ev or ev in call_recvs_e or re.fullmatch(r"[A-Z][A-Z0-9_]{1,}", ev):
                            continue
                        has_non_const_ev = True
                        eg_ev = cur_guards.get(ev, set())
                        carried_non_const = set(eg_ev) if carried_non_const is None else (carried_non_const & eg_ev)

                    base_carried = (carried_non_const if carried_non_const is not None else set()) if has_non_const_ev else set()
                    eff_g = base_carried | set(st.sanitized_guards) | call_san
                    cur_guards[st.target] = eff_g
                    if st.sanitized_guards:
                        fn_verified_guards.update(st.sanitized_guards)
                    cur_concat[st.target] = st.is_dynamic_concat or any(cur_concat.get(ev, False) for ev in st.expr_vars)
                    _sync_closures()

                elif isinstance(st, _GuardStmt):
                    for gv in st.guarded_vars:
                        _seed_ev(gv)
                        cur_defined.add(gv)
                        cur_guards.setdefault(gv, set()).update(st.guards)
                        coll_g = fn.elem_to_collection.get(gv)
                        if coll_g:
                            _seed_ev(coll_g)
                            cur_defined.add(coll_g)
                            cur_guards.setdefault(coll_g, set()).update(st.guards)
                    if st.guards:
                        fn_verified_guards.update(st.guards)
                    _sync_closures()
                    for gc, truthy in st.guard_calls:
                        for avs in gc.arg_vars:
                            for av in avs:
                                _seed_ev(av)
                        _sync_closures()
                        if truthy:
                            _apply_guard_call(gc, is_bool_pred=True)

                elif isinstance(st, _CallStmt):
                    for avs in st.call.arg_vars:
                        for av in avs:
                            _seed_ev(av)
                    _sync_closures()
                    _apply_guard_call(st.call, is_bool_pred=False)
                    _record_call_to_callees(st.call)

                elif isinstance(st, _SinkStmt):
                    had_sink_stmt = True
                    for av in st.arg_vars:
                        _seed_ev(av)
                    _sync_closures()
                    inline_san = set(st.inline_guards)
                    for ic in st.inline_calls:
                        _, cs = _record_call_to_callees(ic)
                        inline_san |= cs
                    if inline_san:
                        fn_verified_guards.update(inline_san)

                    if st.is_const_arg:
                        fn_verified_guards.add(st.required_guard)
                        continue
                    if st.arg_vars and st.arg_vars.issubset(cur_consts) and not (st.arg_vars & cur_tainted):
                        fn_verified_guards.add(st.required_guard)
                        continue
                    all_sinks_const_overwritten = False
                    req_g = st.required_guard
                    non_const_sink_vars = [av for av in st.arg_vars if av not in cur_consts]
                    if req_g not in inline_san:
                        if not st.arg_vars or any(req_g not in cur_guards.get(av, set()) for av in non_const_sink_vars):
                            if not (st.requires_concat_for_sql and all(not cur_concat.get(av, False) and av not in fn.params for av in non_const_sink_vars)):
                                unguarded_sink_domains.add(req_g)
                                if st.sink_signal == "code_eval":
                                    had_unguarded_code_eval = True
                    if st.sink_signal == "code_eval" and not had_unguarded_code_eval:
                        fn_verified_guards.add("escape")

                elif isinstance(st, _ReturnStmt):
                    for rc in st.ret_calls:
                        for avs in rc.arg_vars:
                            for av in avs:
                                _seed_ev(av)
                        _sync_closures()
                        _record_call_to_callees(rc)

            _sync_closures()
            return cur_defined, cur_consts, cur_tainted, cur_guards, cur_concat

        defined_vars, var_const_overwritten, tainted_vars, var_guards, var_concat = _exec_eval_stmts(
            fn.stmts,
            defined_vars,
            var_const_overwritten,
            tainted_vars,
            var_guards,
            var_concat,
        )
        if had_unguarded_code_eval and fn.language in {"js", "ts"}:
            fn_verified_guards.add("eval_violated")

        if unguarded_sink_domains:
            fn_verified_guards -= unguarded_sink_domains
            if "escape" in unguarded_sink_domains:
                fn_verified_guards.discard("ssti_sandbox")

        # Evaluate multi-binary CWE-88 obligations across all `_Cwe88Sink`s in `fn` (Python & JS/TS)
        if fn.cwe88_sinks:
            all_cwe88_safe = True
            for cs88 in fn.cwe88_sinks:
                bin_flag_tok = f"opt_flags:{cs88.binary}"
                alt_flag_tok = "opt_flags:ssh" if cs88.binary == "scp" else bin_flag_tok

                def _has_pos_guard(v: str) -> bool:
                    if v in var_const_overwritten:
                        return True
                    vg = var_guards.get(v, set())
                    return bool(vg & {"opt_nodash", "opt_flags", bin_flag_tok, alt_flag_tok})

                def _has_bag_guard(v: str) -> bool:
                    if v in var_const_overwritten:
                        return True
                    vg = var_guards.get(v, set())
                    return bool(vg & {"opt_flags", bin_flag_tok, alt_flag_tok})

                def _has_proto_guard(v: str) -> bool:
                    if v in var_const_overwritten:
                        return True
                    vg = var_guards.get(v, set())
                    if "opt_proto" in vg:
                        return True
                    if cs88.binary in {"scp", "tar"} and "opt_path_anchored" in vg:
                        return True
                    # Check sibling-parameter array correlation at intra-class callers
                    # (e.g. `_scp(host, localPath, [localPath, `${host}:${remote}`])` where `localPath` is validated inside `_scp`)
                    if v in fn.params:
                        p_idx = fn.params.index(v)
                        sib_ok = False
                        caller_sites = 0
                        for caller_fn in funcs:
                            if caller_fn.func_id == fn.func_id:
                                continue
                            for cc in _iter_all_calls_in_stmts(caller_fn.stmts):
                                    if fn in resolver.resolve(caller_fn, cc) and p_idx < len(cc.arg_vars):
                                        caller_sites += 1
                                        arr_vars = cc.arg_vars[p_idx]
                                        # Every caller variable feeding `arr_vars` that is also passed as a sibling parameter
                                        # must be guarded in `fn` (`opt_proto` for local path, `opt_nodash` for host)
                                        covered_siblings: set[str] = set()
                                        for sib_i in range(min(len(fn.params), len(cc.arg_vars))):
                                            if sib_i == p_idx:
                                                continue
                                            sib_param = fn.params[sib_i]
                                            sib_vg = var_guards.get(sib_param, set())
                                            if "opt_proto" in sib_vg or "opt_path_anchored" in sib_vg:
                                                covered_siblings |= cc.arg_vars[sib_i]
                                        if covered_siblings:
                                            sib_ok = True
                                        else:
                                            sib_ok = False
                                            break
                        if caller_sites > 0 and sib_ok:
                            return True
                    return False

                for uvs in cs88.unseparated_pos_vars:
                    if not all(_has_pos_guard(v) for v in uvs):
                        all_cwe88_safe = False
                        break
                if not all_cwe88_safe:
                    break
                for pvs in cs88.protocol_arg_vars:
                    if not all(_has_proto_guard(v) for v in pvs):
                        all_cwe88_safe = False
                        break
                if not all_cwe88_safe:
                    break
                for ovs in cs88.option_bag_vars:
                    if not all(_has_bag_guard(v) for v in ovs):
                        all_cwe88_safe = False
                        break
                if not all_cwe88_safe:
                    break
            if all_cwe88_safe:
                fn_verified_guards.add("opt_safe")
            else:
                fn_verified_guards.discard("opt_safe")
                fn_verified_guards.add("opt_violated")

        # Evaluate JS/TS git task-command spread pipeline (`simple-git` `spawn.args` plugin verification)
        if fn.has_js_git_task_spread and js_spawn_args_guarded:
            fn_verified_guards.add("opt_safe")

        # Closed-world pure-`__slots__` / `__setstate__` disproof for internal `setattr(param0, k, v)` helpers
        if not fn.is_exported and fn.dynamic_setattr_param0:
            sites_p0 = direct_call_sites.get(fn.func_id) or []
            if sites_p0 and all(
                (c_fn.class_name in pure_slots_classes and (c_call.arg0_is_self or c_fn.is_protocol_hook))
                for c_fn, c_call in sites_p0
            ):
                fn_verified_guards.add("slot_safe")

        # Pinpoint atomic path-constraint contradiction disproof (`P(C) ∩ N(C) != ∅`)
        if fn.infeasible_sink_pruned:
            fn_verified_guards.add("infeasible_path")
            const_disproofs_out.append(
                {
                    "rel_path": fn.rel_path,
                    "start_line": fn.start_line,
                    "method_name": fn.method_name,
                    "disproof_kind": "infeasible_path",
                    "overwritten_vars": [],
                }
            )

        # Mark non-public-reachable internal helpers for Dual K4 `LATENT_VIOLATED` stratification
        if fn.func_id not in public_reachable and not fn.infeasible_sink_pruned and "slot_safe" not in fn_verified_guards:
            fn_verified_guards.add("latent_boundary")

        if fn_verified_guards:
            verified_guards_out.append(
                {
                    "rel_path": fn.rel_path,
                    "start_line": fn.start_line,
                    "method_name": fn.method_name,
                    "guards": sorted(fn_verified_guards),
                }
            )

        if had_sink_stmt and all_sinks_const_overwritten and var_const_overwritten:
            const_disproofs_out.append(
                {
                    "rel_path": fn.rel_path,
                    "start_line": fn.start_line,
                    "method_name": fn.method_name,
                    "disproof_kind": "const_overwrite",
                    "overwritten_vars": sorted(var_const_overwritten),
                }
            )

    if ffi_native_targets:
        for fn in funcs:
            if not fn.is_exported or fn.func_id not in public_reachable or incoming_calls_count[fn.func_id] > 0:
                continue
            fsum = summaries.get(fn.func_id)
            if fsum is None or not fsum.param_sinks:
                continue
            c_params_here = const_params_by_fn.get(fn.func_id, set())
            for ps in fsum.param_sinks:
                fmeta = ps.ffi_sink_meta
                if fmeta is None or ps.param_idx in c_params_here or ps.param_idx >= len(fn.params):
                    continue
                if ps.hop_count > max_hops:
                    continue
                pname = fn.params[ps.param_idx]
                s_id_key = str(fmeta["native_symbol"])
                fkey = (fn.func_id, s_id_key, ps.sink_kind, ps.sink_line)
                if fkey in seen_finding_keys:
                    continue
                seen_finding_keys.add(fkey)
                entry_step = {
                    "symbol": fn.symbol,
                    "role": "entry_source",
                    "rel_path": fn.rel_path,
                    "line": fn.start_line,
                    "detail": f"public exported parameter '{pname}' (arg {ps.param_idx}) flows unguarded across FFI",
                }
                findings.append(
                    {
                        "violation_kind": "ir_ssa_ffi_taint_to_sink",
                        "sink_kind": ps.sink_kind,
                        "sink_signal": ps.sink_signal,
                        "hop_count": ps.hop_count,
                        "crosses_jni": False,
                        "entry_rel_path": fn.rel_path,
                        "entry_symbol": fn.symbol,
                        "entry_class": fn.class_name,
                        "entry_method": fn.method_name,
                        "entry_start_line": fn.start_line,
                        "entry_end_line": fn.end_line,
                        "entry_language": fn.language,
                        "sink_rel_path": str(fmeta["native_rel_path"]),
                        "sink_symbol": s_id_key,
                        "sink_class": str(fmeta["native_class"]),
                        "sink_method": str(fmeta["native_method"]),
                        "sink_start_line": int(fmeta["native_start_line"]),
                        "sink_end_line": int(fmeta["native_end_line"]),
                        "sink_line": ps.sink_line,
                        "sink_language": str(fmeta["native_language"]),
                        "guard_note": f"unguarded_ffi_{ps.required_guard}_{ps.hop_count}hop",
                        "witness_chain": [entry_step, *ps.witness_tail],
                    }
                )

    vg_by_key: dict[tuple[str, int, str], set[str]] = {
        (v["rel_path"], v["start_line"], v["method_name"]): set(v["guards"])
        for v in verified_guards_out
    }
    existing_disproofs = {
        (d["rel_path"], d["start_line"], d["method_name"]) for d in const_disproofs_out
    }
    for fn in funcs:
        if fn.is_entry or incoming_calls_count[fn.func_id] < 1:
            continue
        has_local_sink = any(isinstance(s, _SinkStmt) for s in _iter_all_stmts(fn.stmts))
        if not has_local_sink:
            continue
        if not fn.is_exported or not fn.is_entry:
            dkey = (fn.rel_path, fn.start_line, fn.method_name)
            if incoming_all_const.get(fn.func_id, False) and not fn.is_exported and dkey not in existing_disproofs:
                existing_disproofs.add(dkey)
                const_disproofs_out.append(
                    {
                        "rel_path": fn.rel_path,
                        "start_line": fn.start_line,
                        "method_name": fn.method_name,
                        "disproof_kind": "const_overwrite",
                        "overwritten_vars": list(fn.params[:4]),
                    }
                )
            cg = incoming_common_guards.get(fn.func_id)
            if cg:
                vg_by_key.setdefault(dkey, set()).update(cg)

    merged_vg = [
        {"rel_path": rel, "start_line": sln, "method_name": mn, "guards": sorted(gs), "py_js": True}
        for (rel, sln, mn), gs in vg_by_key.items()
        if gs
    ]
    return findings, merged_vg, const_disproofs_out, unresolved_ext_hits


_PY_IMPORT_EXTRACT_RE = re.compile(
    r"^[ \t]*(?:from[ \t]+([A-Za-z0-9_.]+)[ \t]+import[ \t]+([^#\n]+)|import[ \t]+([A-Za-z0-9_., \t]+))",
    re.MULTILINE,
)
_PY_ACTIVE_PARTICIPANT_RE = re.compile(
    r"(?:@\s*[A-Za-z_]|\b(?:request|req|Depends|input|argv|environ|subprocess|popen|system|"
    r"pickle|cPickle|dill|cloudpickle|marshal|yaml|torch|eval|exec|render_template_string|"
    r"from_string|Template|SandboxedEnvironment|ImmutableSandboxedEnvironment|execute|RawSQL|"
    r"open|send_file|FileResponse|rmtree|unlink|remove|"
    r"requests|urlopen|httpx|setattr|__dict__|realpath|commonpath|shlex|escape|secure_filename|"
    r"SafeLoader|urlparse|git|tar|gtar|bsdtar|rsync|curl|wget|ssh|scp|sftp|find|create_subprocess_exec|check_unsafe)\b)"
)


def _select_active_py_files(source_root: Path, py_rels: list[str]) -> list[str]:
    """Sound closed-world filter: keep `.py` files that are imported anywhere OR contain sources/entries/sinks/guards."""
    if len(py_rels) <= 40:
        return py_rels

    raw_by_rel: dict[str, str] = {}
    imported_tokens: set[str] = set()
    for rel in py_rels:
        fp = source_root / rel
        try:
            txt = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if "def " not in txt:
            continue
        raw_by_rel[rel] = txt
        for m in _PY_IMPORT_EXTRACT_RE.finditer(txt):
            if m.group(1):
                mod = m.group(1).lstrip(".")
                if mod:
                    imported_tokens.add(mod)
                    imported_tokens.add(mod.rsplit(".", 1)[-1])
                for item in m.group(2).split(","):
                    tok = item.strip().split(" as ", 1)[0].strip()
                    if tok and tok != "*":
                        imported_tokens.add(tok)
            elif m.group(3):
                for item in m.group(3).split(","):
                    mod = item.strip().split(" as ", 1)[0].strip()
                    if mod:
                        imported_tokens.add(mod)
                        imported_tokens.add(mod.rsplit(".", 1)[-1])

    kept: list[str] = []
    for rel, txt in raw_by_rel.items():
        mod_key = _py_module_key_from_rel(rel)
        stem = Path(rel).stem
        if (
            mod_key in imported_tokens
            or stem in imported_tokens
            or _PY_ACTIVE_PARTICIPANT_RE.search(txt)
        ):
            kept.append(rel)
    return kept


def analyze_py_js_ir_ssa(
    source_root: Path,
    py_js_rel_files: list[str],
    *,
    max_hops: int = 12,
    external_summaries: dict[str, dict[str, Any]] | None = None,
    auto_eig_second_pass: bool = True,
    ffi_native_targets: dict[str, dict[str, Any]] | None = None,
    rpc_registered_entries: set[tuple[str, str]] | None = None,
    gated_serde_classes: set[str] | None = None,
) -> dict[str, Any]:
    """Run multi-hop Tarjan SCC IR/SSA taint, guard & constant-disproof analysis across Python and JS/TS."""
    funcs: list[_IrFunc] = []
    class_bases: dict[str, list[str]] = {}

    py_only = [r for r in py_js_rel_files if Path(r).suffix.lower() == ".py"]
    js_only = [r for r in py_js_rel_files if Path(r).suffix.lower() in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}]
    active_py = set(_select_active_py_files(source_root, py_only))
    if ffi_native_targets or external_summaries:
        ext_keys = set((ffi_native_targets or {}).keys()) | set((external_summaries or {}).keys())
        for prel in py_only:
            if prel in active_py:
                continue
            try:
                ptxt = (source_root / prel).read_text(encoding="utf-8", errors="ignore")
                if any(ek in ptxt for ek in ext_keys):
                    active_py.add(prel)
            except OSError:
                pass

    for rel in py_only:
        if rel not in active_py:
            continue
        fp = source_root / rel
        if fp.is_file():
            funcs.extend(_lower_python_file(fp, rel, class_bases))
    raw_js_by_rel: dict[str, str] = {}
    for rel in js_only:
        fp = source_root / rel
        if fp.is_file():
            try:
                if fp.stat().st_size <= 400_000:
                    raw_js_by_rel[rel] = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                pass
            funcs.extend(_lower_js_ts_file(fp, rel, class_bases))
    js_spawn_args_guarded = _has_verified_js_spawn_args_guard(raw_js_by_rel)
    if rpc_registered_entries:
        for fn_r in funcs:
            if (fn_r.rel_path, fn_r.method_name) in rpc_registered_entries:
                fn_r.is_entry = True
                fn_r.is_exported = True
                fn_r.tainted_entry_params = set(range(len(fn_r.params)))
    if gated_serde_classes:
        # Collect ancestor bases of gated serializer strategy classes (e.g. `Serde` base of `PickleSerde`)
        gated_with_bases = set(gated_serde_classes)
        for gc in list(gated_serde_classes):
            for b_cls in class_bases.get(gc, ()):
                if "Serde" in b_cls or "Serializer" in b_cls:
                    gated_with_bases.add(b_cls)
        for fn_s in funcs:
            if fn_s.class_name in gated_serde_classes:
                fn_s.is_entry = False
                fn_s.is_exported = False
                fn_s.tainted_entry_params = set()
            elif fn_s.class_name in gated_with_bases and fn_s.method_name == "parse_request":
                # Dispatch-table serializer `parse_request` is contract-routed, not a standalone mounted HTTP route
                fn_s.is_entry = False
                fn_s.tainted_entry_params = set()

    if not funcs:
        return {
            "findings": [],
            "verified_guards": [],
            "ssa_const_disproofs": [],
            "auto_verified_summaries": {},
            "external_eig_summaries": [],
            "stats": {"py_js_functions_lowered": 0, "py_js_sccs": 0},
        }

    resolver = _CallResolver(funcs, class_bases)
    idx_of = {f.func_id: i for i, f in enumerate(funcs)}

    adj: list[list[int]] = [[] for _ in range(len(funcs))]
    for i, fn in enumerate(funcs):
        seen_c: set[int] = set()
        for c in _iter_all_calls_in_stmts(fn.stmts):
            for cal in resolver.resolve(fn, c):
                j = idx_of.get(cal.func_id)
                if j is not None and j != i and j not in seen_c:
                    seen_c.add(j)
                    adj[i].append(j)

    sccs = _tarjan_scc_py(len(funcs), adj)

    def _run_scc_pass(active_ext: dict[str, dict[str, Any]]) -> dict[str, _FuncSummary]:
        sums: dict[str, _FuncSummary] = {f.func_id: _FuncSummary() for f in funcs}
        for comp in sccs:
            max_iter = 1 if len(comp) == 1 else min(6, len(comp) + 2)
            for _ in range(max_iter):
                changed = False
                for f_idx in comp:
                    fn = funcs[f_idx]
                    old_s = sums[fn.func_id]
                    new_s = _solve_single_func_summary(fn, resolver, sums, active_ext, max_hops=max_hops, ffi_native_targets=ffi_native_targets)
                    if (
                        new_s.validator_param_guards != old_s.validator_param_guards
                        or new_s.bool_pred_param_guards != old_s.bool_pred_param_guards
                        or new_s.return_sanitized_guards != old_s.return_sanitized_guards
                        or new_s.param_to_return != old_s.param_to_return
                        or len(new_s.param_sinks) != len(old_s.param_sinks)
                    ):
                        sums[fn.func_id] = new_s
                        changed = True
                if not changed:
                    break
        return sums

    active_ext: dict[str, dict[str, Any]] = dict(external_summaries or {})
    summaries = _run_scc_pass(active_ext)
    findings, verified_guards, const_disproofs, unresolved_hits = _evaluate_entry_and_disproofs(
        funcs, resolver, summaries, active_ext, max_hops=max_hops, js_spawn_args_guarded=js_spawn_args_guarded, ffi_native_targets=ffi_native_targets
    )

    auto_verified: dict[str, dict[str, Any]] = {}
    eig_candidates: list[dict[str, Any]] = []
    for ext_sym, hit_cnt in unresolved_hits.most_common(25):
        eig_score = round(math.log2(1.0 + hit_cnt) * 0.85, 4)
        eig_candidates.append({"symbol": ext_sym, "call_sites": hit_cnt, "eig_bits": eig_score})
        if auto_eig_second_pass and ext_sym not in active_ext:
            bare_ext = ext_sym.rsplit(".", 1)[-1]
            cand_spec = _KNOWN_EXTERNAL_SANITIZER_SPECS.get(ext_sym) or _KNOWN_EXTERNAL_SANITIZER_SPECS.get(bare_ext)
            if cand_spec is not None:
                ok, _ = verify_external_summary_spec(ext_sym, cand_spec, trust_tier="auto_eig")
                if ok:
                    auto_verified[ext_sym] = dict(cand_spec)

    if auto_verified:
        merged_ext = {**active_ext, **auto_verified}
        summaries = _run_scc_pass(merged_ext)
        findings, verified_guards, const_disproofs, _ = _evaluate_entry_and_disproofs(
            funcs, resolver, summaries, merged_ext, max_hops=max_hops, js_spawn_args_guarded=js_spawn_args_guarded, ffi_native_targets=ffi_native_targets
        )

    return {
        "findings": findings,
        "verified_guards": verified_guards,
        "ssa_const_disproofs": const_disproofs,
        "auto_verified_summaries": auto_verified,
        "external_eig_summaries": eig_candidates,
        "stats": {
            "py_js_functions_lowered": len(funcs),
            "py_js_sccs": len(sccs),
            "py_js_multihop_findings": len(findings),
            "py_js_verified_guards": len(verified_guards),
            "py_js_const_disproofs": len(const_disproofs),
        },
    }

__all__ = [k for k in list(globals()) if not k.startswith("__")]
