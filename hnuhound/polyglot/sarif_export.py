"""SARIF v2.1.0 exporter and counterfactual proof certificate generator."""

from __future__ import annotations

from typing import Any

from ..models import SurfaceNode

# ---------------------------------------------------------------------------
# 4. Enhanced SARIF v2.1.0 Exporter with Formal Counterfactual Proof Chains
# ---------------------------------------------------------------------------

_SARIF_RULE_CWE_MAP: dict[str, tuple[str, str]] = {
    "ipc_unvalidated_protocol_open": ("CWE-939", "Improper Authorization in Handler for Custom URL Scheme"),
    "ipc_untrusted_exec_or_openpath": ("CWE-78", "Improper Neutralization of Special Elements used in an OS Command"),
    "ipc_unconfined_file_access": ("CWE-22", "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')"),
    "electron_postmessage_weak_origin": ("CWE-346", "Origin Validation Error"),
    "rpc_untrusted_serde_dispatch": ("CWE-502", "Deserialization of Untrusted Data"),
    "rpc_unauthenticated_zmq_deser": ("CWE-502", "Deserialization of Untrusted Data"),
    "python_unsafe_deserialization": ("CWE-502", "Deserialization of Untrusted Data"),
    "python_ssti_template_injection": ("CWE-1336", "Improper Neutralization of Special Elements Used in a Template Engine"),
    "python_shell_command_exec": ("CWE-78", "Improper Neutralization of Special Elements used in an OS Command"),
    "python_sql_orm_injection": ("CWE-89", "Improper Neutralization of Special Elements used in an SQL Command"),
    "python_dynamic_attr_pollution": ("CWE-915", "Improperly Controlled Modification of Dynamically-Determined Object Attributes"),
    "python_code_eval": ("CWE-94", "Improper Control of Generation of Code ('Code Injection')"),
    "js_code_eval": ("CWE-94", "Improper Control of Generation of Code ('Code Injection')"),
    "java_script_engine_eval": ("CWE-94", "Improper Control of Generation of Code ('Code Injection')"),
    "go_command_arg_injection": ("CWE-88", "Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')"),
    "php_mail_arg_injection": ("CWE-88", "Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')"),
    "js_prototype_pollution_cwe1321": ("CWE-1321", "Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')"),
    "cwe88_argument_option_injection": ("CWE-88", "Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')"),
    "smt_ffi_buffer_bounds": ("CWE-125", "Out-of-bounds Read"),
    "smt_napi_utf16_unit_overflow": ("CWE-787", "Out-of-bounds Write"),
    "smt_jni_arg_int_overflow": ("CWE-190", "Integer Overflow or Wraparound"),
    "smt_jni_truncated_array_alloc": ("CWE-131", "Incorrect Calculation of Buffer Size"),
    "smt_bv_alloc_overflow": ("CWE-190", "Integer Overflow or Wraparound"),
    "ir_ssa_ffi_taint_to_sink": ("CWE-78", "Cross-Language FFI Taint Flow to Native Sink"),
    "ir_ssa_jni_native_taint_to_sink": ("CWE-787", "Cross-JNI Unchecked Native Memory/Sink Operation"),
    "ir_ssa_multihop_taint_to_sink": ("CWE-20", "Multi-Hop Interprocedural Taint Flow to Security Sink"),
    "java_arbitrary_file_write": ("CWE-22", "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')"),
    "zip_slip_unvalidated_entry": ("CWE-22", "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')"),
    "sibling_missing_auth_guard": ("CWE-862", "Missing Authorization (Sibling Endpoint Guard Asymmetry)"),
    "sibling_missing_path_guard": ("CWE-22", "Improper Limitation of a Pathname to a Restricted Directory (Sibling Path Guard Asymmetry)"),
}

_COUNTERFACTUAL_GUARD_SCHEMAS: dict[str, str] = {
    "ipc_unvalidated_protocol_open": "Require(new URL(url).protocol in {'http:', 'https:'})",
    "ipc_untrusted_exec_or_openpath": "Require(TrustedMainProcessRegistry.get(token) || CanonicalExtAllowlist(realpath(path)))",
    "ipc_unconfined_file_access": "Require(BlessedOrConfiguredPaths.has(realpath(path)) || CanonicalPrefixConfinement(path, baseDir))",
    "rpc_untrusted_serde_dispatch": "Reject(is_main_server && ContentType == 'application/vnd.*+pickle') && Allowlist({'application/json', 'multipart/form-data'})",
    "rpc_unauthenticated_zmq_deser": "Require(hmac.compare_digest(tag, expected_mac) || SafeSchemaDecode(msgpack.unpackb, json.loads))",
    "python_unsafe_deserialization": "Require(SafeLoader / weights_only=True / JSON-or-Msgpack schema || InternalOnlyBoundary)",
    "cwe88_argument_option_injection": "Require(EndOfOptionsDelimiter('--') && RejectDangerousFlags('-c', '--upload-pack', '--checkpoint-action', '-o ProxyCommand', '-exec'))",
    "java_script_engine_eval": "Require(DisableUntrustedScriptEngineEval || ClassFilterAllowlist(script))",
    "go_command_arg_injection": "Require(EndOfOptionsDelimiter('--') && RejectLeadingDashArgs(args))",
    "php_mail_arg_injection": "Require(isShellSafe(sender) && escapeshellarg(param))",
    "js_prototype_pollution_cwe1321": "Require(Object.hasOwn(obj, key) && !(key in {'__proto__', 'constructor', 'prototype'}))",
    "smt_ffi_buffer_bounds": "Require(buf_len >= sizeof(TargetDerefType) && buf_len == expected_exact_bytes)",
    "smt_napi_utf16_unit_overflow": "Require(unit_capacity <= sizeof(utf16_buf) / sizeof(char16_t))",
    "smt_jni_arg_int_overflow": "Require((long)arr.length * elem_stride <= Integer.MAX_VALUE)",
    "smt_jni_truncated_array_alloc": "Require(uncompressedByteLen % elem_stride == 0)",
    "ir_ssa_jni_native_taint_to_sink": "Require(offset >= 0 && length >= 0 && (long)offset + length <= array.length)",
    "ir_ssa_ffi_taint_to_sink": "Require(DominatorSanitizerOrAllowlist(arg) before FFI call)",
    "ir_ssa_multihop_taint_to_sink": "Require(DominatorGuard(required_domain) along all entry-to-sink paths)",
    "sibling_missing_auth_guard": "Require(AuthGuard matching majority sibling endpoints/methods in the same router/service/class)",
    "sibling_missing_path_guard": "Require(CanonicalPathConfinement matching majority file-touching sibling endpoints/methods)",
}


def _step_role_to_sarif_kinds(role: str) -> list[str]:
    rl = role.lower()
    if "source" in rl or "caller" in rl or "entry" in rl:
        return ["source"]
    if "sink" in rl:
        return ["sink"]
    if any(k in rl for k in ("ffi", "jni", "ipc", "rpc", "zmq", "router")):
        return ["pass", "bridge"]
    return ["pass", "function"]


def build_counterfactual_proof_certificate(
    n: SurfaceNode,
    *,
    eig_bits: float = 0.0,
) -> dict[str, Any]:
    """Synthesize a formal Dual-K4 counterfactual witness or discharge certificate for `n`."""
    lv = n.logic_verdict or {}
    ctx = n.context or {}
    k3 = str(lv.get("status", "UNPROVEN"))
    k4 = str(lv.get("k4_status") or ("MANIFEST_VIOLATED" if k3 == "VIOLATED" else k3))
    viols = list(lv.get("explicit_violations") or ())
    latent_viols = list(lv.get("latent_violations") or ())
    obligations = list(lv.get("obligations") or ())
    horn_rules = list(lv.get("horn_rules_fired") or ())
    smt_records = list(ctx.get("smt_z3") or ())
    v_guards = list(ctx.get("ir_ssa_verified_guards") or ())
    b_links = list(ctx.get("boundary_links") or ())

    if k4 in {"MANIFEST_VIOLATED", "LATENT_VIOLATED"}:
        active_v = viols if k4 == "MANIFEST_VIOLATED" else latent_viols
        primary_v = active_v[0] if active_v else (n.signals[0] if n.signals else "unproven_obligation")
        sat_witnesses = [
            {"check": r.get("check"), "expr": r.get("expr"), "witness": r.get("witness")}
            for r in smt_records
            if r.get("result") == "SAT" or r.get("verdict") == "VIOLATED"
        ]
        guard_schema = _COUNTERFACTUAL_GUARD_SCHEMAS.get(
            primary_v,
            f"Require({', '.join(o.get('obligation', 'GUARD') for o in obligations if o.get('k3') != 'SATISFIED') or 'DominatorGuard'})",
        )
        est_post_score = round(min(24.0, max(4.5, float(n.priority_score) * 0.22)), 2)
        return {
            "polarity": "VIOLATION_WITNESS",
            "k4_verdict": k4,
            "reachability_scope": "PUBLIC_MANIFEST" if k4 == "MANIFEST_VIOLATED" else "INTERNAL_LATENT",
            "derivation_rules": horn_rules or ["ExplicitSafetyViolation(m) |- ManifestSafetyViolated(m)"],
            "violated_predicates": active_v,
            "smt_sat_witnesses": sat_witnesses,
            "cross_boundary_contracts": [
                {"uri": b.get("uri"), "protocol": b.get("protocol"), "marshalling": b.get("marshalling")}
                for b in b_links[:6]
                if isinstance(b, dict)
            ],
            "missing_obligations": [o.get("obligation") for o in obligations if o.get("k3") != "SATISFIED"],
            "minimal_counterfactual_guard": {
                "predicate_schema": guard_schema,
                "target_k4_after_guard": "SATISFIED",
                "estimated_post_guard_score": est_post_score,
                "estimated_score_drop": round(float(n.priority_score) - est_post_score, 2),
            },
        }

    if k4 == "SATISFIED":
        unsat_proofs = [
            {"check": r.get("check"), "expr": r.get("expr"), "result": r.get("result")}
            for r in smt_records
            if r.get("result") == "UNSAT" or r.get("verdict") == "SATISFIED"
        ]
        if unsat_proofs:
            mech = "z3_or_algebraic_bounds_unsat"
        elif "infeasible_path" in v_guards or ctx.get("ir_ssa_infeasible_path"):
            mech = "pinpoint_atomic_path_contradiction"
        elif "caller_guarded_jni_bounds" in v_guards:
            mech = "cross_language_caller_precondition_discharge"
        elif any(g in v_guards for g in ("rpc_serde_safe", "ipc_protocol_safe", "ipc_path_safe", "ipc_exec_safe", "zmq_rpc_safe")):
            mech = "cross_process_rpc_ipc_contract_gate"
        elif ctx.get("ir_ssa_const_overwritten") or any(g.startswith(("param_const:", "field_const:")) for g in v_guards):
            mech = "closed_world_ssa_constant_disproof"
        elif "slot_safe" in v_guards:
            mech = "closed_world_pure_slots_disproof"
        elif v_guards:
            mech = "ir_ssa_dominating_guard_summary"
        else:
            mech = "hoare_check_before_use_precondition"

        discharged_obs = [o.get("obligation") for o in obligations if o.get("k3") == "SATISFIED"]
        return {
            "polarity": "DISCHARGE_CERTIFICATE",
            "k4_verdict": "SATISFIED",
            "proof_mechanism": mech,
            "verified_guards": v_guards,
            "smt_unsat_certificates": unsat_proofs,
            "discharged_obligations": discharged_obs,
            "counterfactual_ablation": {
                "if_guards_removed": v_guards or discharged_obs,
                "ablated_k4_verdict": "MANIFEST_VIOLATED" if ctx.get("exported", True) else "LATENT_VIOLATED",
            },
        }

    return {
        "polarity": "OPEN_OBLIGATION",
        "k4_verdict": "UNPROVEN",
        "unproven_obligations": [o.get("obligation") for o in obligations if o.get("k3") != "SATISFIED"],
        "eig_information_gain_bits": round(float(eig_bits), 4),
    }


def export_sarif_v210(
    nodes: list[SurfaceNode],
    *,
    tool_version: str = "2.18.0",
    next_probes: list[dict[str, Any]] | None = None,
    baseline_nodes: list[dict[str, Any]] | list[SurfaceNode] | None = None,
    patch_verification: dict[str, Any] | None = None,
    boundary_linker: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an OASIS SARIF v2.1.0 document with multi-hop `codeFlows`, cross-boundary
    `relatedLocations` & `graphs`, CWE `taxonomies`, and formal counterfactual proof chains."""
    probe_eig = {str(p.get("node_id", "")): float(p.get("eig_score", 0.0)) for p in (next_probes or [])}
    rules_seen: dict[str, dict[str, Any]] = {}
    cwe_taxa_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    # Optional pre-patch baseline index (`symbol -> baseline_dict`) for counterfactual diffing
    base_by_sym: dict[str, dict[str, Any]] = {}
    if baseline_nodes:
        for bn in baseline_nodes:
            if isinstance(bn, SurfaceNode):
                bsym = bn.symbol
                blv = bn.logic_verdict or {}
                bk3 = str(blv.get("status", "UNPROVEN"))
                bk4 = str(blv.get("k4_status") or ("MANIFEST_VIOLATED" if bk3 == "VIOLATED" else bk3))
                base_by_sym[bsym] = {
                    "symbol": bsym,
                    "file_path": bn.file_path,
                    "start_line": bn.start_line,
                    "end_line": bn.end_line,
                    "k3_status": bk3,
                    "k4_status": bk4,
                    "priority_score": round(float(bn.priority_score), 2),
                    "explicit_violations": list(blv.get("explicit_violations") or ()),
                }
            elif isinstance(bn, dict):
                bsym = str(bn.get("symbol") or "")
                blv = bn.get("logic_verdict") or {}
                bk3 = str(blv.get("status", "UNPROVEN"))
                bk4 = str(blv.get("k4_status") or ("MANIFEST_VIOLATED" if bk3 == "VIOLATED" else bk3))
                if bsym:
                    base_by_sym[bsym] = {
                        "symbol": bsym,
                        "file_path": str(bn.get("file_path") or ""),
                        "start_line": int(bn.get("start_line", 1) or 1),
                        "end_line": int(bn.get("end_line", 1) or 1),
                        "k3_status": bk3,
                        "k4_status": bk4,
                        "priority_score": round(float(bn.get("priority_score", 0.0) or 0.0), 2),
                        "explicit_violations": list(blv.get("explicit_violations") or ()),
                    }

    def _register_rule(rid: str, default_err: bool) -> list[dict[str, Any]]:
        cwe_pair = _SARIF_RULE_CWE_MAP.get(rid)
        taxa_refs: list[dict[str, Any]] = []
        if cwe_pair is not None:
            cwe_id, cwe_title = cwe_pair
            if cwe_id not in cwe_taxa_seen:
                cwe_taxa_seen[cwe_id] = {
                    "id": cwe_id,
                    "name": cwe_title,
                    "shortDescription": {"text": cwe_title},
                }
            cwe_idx = list(cwe_taxa_seen.keys()).index(cwe_id)
            taxa_refs.append({"id": cwe_id, "index": cwe_idx, "toolComponent": {"name": "CWE", "index": 0}})

        if rid not in rules_seen:
            rule_obj: dict[str, Any] = {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": f"Hnuhound deterministic security finding: {rid}"},
                "defaultConfiguration": {"level": "error" if default_err else "warning"},
            }
            if taxa_refs:
                rule_obj["relationships"] = [
                    {"target": tref, "kinds": ["superset"]} for tref in taxa_refs
                ]
            rules_seen[rid] = rule_obj
        return taxa_refs

    counterfactual_transitions: list[dict[str, Any]] = []
    seen_cur_syms: set[str] = set()

    # Provenance DAG accumulators for `runs[0].graphs`
    dag_nodes: dict[str, dict[str, Any]] = {}
    dag_edges: list[dict[str, Any]] = []
    seen_dag_edges: set[tuple[str, str, str]] = set()

    for n in nodes:
        seen_cur_syms.add(n.symbol)
        lv = n.logic_verdict or {}
        ctx = n.context or {}
        k3 = str(lv.get("status", "UNPROVEN"))
        k4 = str(lv.get("k4_status") or ("MANIFEST_VIOLATED" if k3 == "VIOLATED" else k3))
        viols = list(lv.get("explicit_violations") or ())
        latent_viols = list(lv.get("latent_violations") or ())
        rule_id = (
            viols[0]
            if viols
            else (latent_viols[0] if latent_viols else (n.signals[0] if n.signals else "hnuhound_surface_node"))
        )
        taxa_refs = _register_rule(rule_id, k3 == "VIOLATED")

        level = "error" if k3 == "VIOLATED" else ("note" if k3 == "SATISFIED" else "warning")
        obligations = list(lv.get("obligations") or ())
        active_guards = [o.get("obligation") for o in obligations if o.get("k3") == "SATISFIED"]
        missing_guards = [o.get("obligation") for o in obligations if o.get("k3") in {"VIOLATED", "UNPROVEN"}]
        cg = ctx.get("call_graph") or {}

        # 1. Multi-hop & cross-boundary `codeFlows` from `ir_ssa_chains` (with 1-step fallback)
        code_flows: list[dict[str, Any]] = []
        ir_chains = list(ctx.get("ir_ssa_chains") or ())
        if ir_chains:
            for ch in ir_chains[:4]:
                steps = list(ch.get("steps") or ())
                if not steps:
                    continue
                tf_locs: list[dict[str, Any]] = []
                for idx_s, st in enumerate(steps, start=1):
                    st_rel = str(st.get("rel_path") or n.file_path)
                    st_ln = max(1, int(st.get("line", n.start_line) or n.start_line))
                    st_sym = str(st.get("symbol") or n.symbol)
                    st_role = str(st.get("role") or "step")
                    st_det = str(st.get("detail") or "")
                    tf_locs.append(
                        {
                            "executionOrder": idx_s,
                            "nestingLevel": 0 if idx_s in {1, len(steps)} else 1,
                            "kinds": _step_role_to_sarif_kinds(st_role),
                            "location": {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": st_rel},
                                    "region": {"startLine": st_ln, "endLine": st_ln},
                                },
                                "logicalLocations": [{"fullyQualifiedName": st_sym, "kind": "function"}],
                                "message": {"text": f"[{st_role}] {st_sym}: {st_det}"},
                            },
                            "state": {
                                "role": {"text": st_role},
                                "violation_kind": {"text": str(ch.get("violation_kind") or rule_id)},
                                "guard_note": {"text": str(ch.get("guard_note") or "")},
                                "provenance": {"text": str(ch.get("comparator_provenance") or "deterministic_ssa")},
                            },
                        }
                    )
                code_flows.append(
                    {
                        "message": {
                            "text": f"{ch.get('violation_kind', rule_id)}: {ch.get('entry_symbol', n.symbol)} -> {ch.get('sink_symbol', n.symbol)} ({ch.get('hop_count', len(steps))} hops)"
                        },
                        "threadFlows": [{"locations": tf_locs}],
                    }
                )
        if not code_flows:
            code_flows.append(
                {
                    "threadFlows": [
                        {
                            "locations": [
                                {
                                    "executionOrder": 1,
                                    "nestingLevel": 0,
                                    "kinds": ["sink" if k3 == "VIOLATED" else "function"],
                                    "location": {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": n.file_path},
                                            "region": {"startLine": max(1, int(n.start_line)), "endLine": max(1, int(n.end_line))},
                                        },
                                        "logicalLocations": [{"fullyQualifiedName": n.symbol, "kind": "function"}],
                                        "message": {"text": f"{n.symbol} ({k4}, score={n.priority_score:.2f})"},
                                    },
                                }
                            ]
                        }
                    ]
                }
            )

        # 2. Cross-Language / Cross-Process `relatedLocations` & Provenance Graph
        related_locs: list[dict[str, Any]] = []
        b_links = list(ctx.get("boundary_links") or ())
        for idx_b, bl in enumerate(b_links[:8], start=1):
            if not isinstance(bl, dict):
                continue
            b_uri = str(bl.get("uri") or "")
            caller_f = str(bl.get("caller_file") or n.file_path)
            callee_f = str(bl.get("callee_file") or n.file_path)
            caller_s = str(bl.get("caller_symbol") or "")
            callee_s = str(bl.get("callee_symbol") or "")
            partner_f = callee_f if caller_f == n.file_path and callee_f != n.file_path else caller_f
            related_locs.append(
                {
                    "id": idx_b,
                    "physicalLocation": {
                        "artifactLocation": {"uri": partner_f},
                        "region": {"startLine": 1},
                    },
                    "message": {
                        "text": f"BoundaryContract `{b_uri}` ({caller_s} -> {callee_s}, marshalling={bl.get('marshalling', 'direct')})"
                    },
                }
            )
            if caller_s and callee_s and b_uri:
                dag_nodes.setdefault(caller_s, {"id": caller_s, "label": {"text": f"{caller_s} ({caller_f})"}})
                dag_nodes.setdefault(callee_s, {"id": callee_s, "label": {"text": f"{callee_s} ({callee_f})"}})
                ekey = (caller_s, callee_s, b_uri)
                if ekey not in seen_dag_edges:
                    seen_dag_edges.add(ekey)
                    dag_edges.append(
                        {
                            "id": f"e{len(dag_edges) + 1}",
                            "sourceNodeId": caller_s,
                            "targetNodeId": callee_s,
                            "label": {"text": f"{b_uri} [{bl.get('marshalling', 'direct')}]"},
                        }
                    )

        eig_val = probe_eig.get(n.node_id, 0.0)
        cf_proof = build_counterfactual_proof_certificate(n, eig_bits=eig_val)

        # 3. Differential `baselineState` & Counterfactual Patch Transition
        baseline_state: str | None = None
        cf_transition: dict[str, Any] | None = None
        if base_by_sym:
            b_rec = base_by_sym.get(n.symbol)
            if b_rec is None:
                baseline_state = "new"
            elif b_rec["k4_status"] != k4:
                baseline_state = "updated"
                cf_transition = {
                    "symbol": n.symbol,
                    "from_k4": b_rec["k4_status"],
                    "to_k4": k4,
                    "from_score": b_rec["priority_score"],
                    "to_score": round(float(n.priority_score), 2),
                    "score_delta": round(float(n.priority_score) - float(b_rec["priority_score"]), 2),
                    "discharged_violations": [v for v in b_rec["explicit_violations"] if v not in viols],
                    "proof_mechanism": cf_proof.get("proof_mechanism", cf_proof.get("polarity")),
                }
                counterfactual_transitions.append(cf_transition)
            else:
                baseline_state = "unchanged"

        res_entry: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": f"[{k4}] {n.symbol} (score={n.priority_score:.2f}, impact={n.impact_score:.1f}, signals={','.join(n.signals)})"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": n.file_path},
                        "region": {
                            "startLine": max(1, int(n.start_line)),
                            "endLine": max(1, int(n.end_line)),
                        },
                    },
                    "logicalLocations": [{"fullyQualifiedName": n.symbol, "kind": "function"}],
                }
            ],
            "codeFlows": code_flows,
            "properties": {
                "hnuhound_ledger": {
                    "node_id": n.node_id,
                    "symbol": n.symbol,
                    "language": n.language,
                    "k3_status": k3,
                    "k4_status": k4,
                    "priority_score": round(float(n.priority_score), 2),
                    "impact_score": round(float(n.impact_score), 1),
                    "explicit_violations": viols,
                    "latent_violations": latent_viols,
                    "smt_z3": ctx.get("smt_z3") or [],
                    "active_guards": active_guards,
                    "missing_guards": missing_guards,
                    "verified_guards": list(ctx.get("ir_ssa_verified_guards") or ()),
                    "three_axis_quorum": ctx.get("three_axis_quorum"),
                    "evidence_balance": ctx.get("evidence_balance"),
                    "boundary_links": b_links,
                    "poiv_rce_gadgets": ctx.get("poiv_rce_gadgets", []),
                    "entry_reachable": bool(cg.get("entry_reachable") or cg.get("is_entry_point")),
                    "eig_score": round(eig_val, 4),
                },
                "counterfactual_proof": cf_proof,
            },
        }
        if related_locs:
            res_entry["relatedLocations"] = related_locs
        if taxa_refs:
            res_entry["taxa"] = taxa_refs
        if baseline_state is not None:
            res_entry["baselineState"] = baseline_state
        if cf_transition is not None:
            res_entry["properties"]["counterfactual_transition"] = cf_transition

        results.append(res_entry)

    # Emit `"absent"` counterfactual resolution entries for baseline `MANIFEST_VIOLATED` nodes removed in post-patch scan
    if base_by_sym:
        for bsym, b_rec in sorted(base_by_sym.items()):
            if bsym in seen_cur_syms or b_rec["k3_status"] != "VIOLATED":
                continue
            b_rule = b_rec["explicit_violations"][0] if b_rec["explicit_violations"] else "resolved_baseline_violation"
            _register_rule(b_rule, False)
            cf_trans_abs = {
                "symbol": bsym,
                "from_k4": b_rec["k4_status"],
                "to_k4": "ABSENT_RESOLVED",
                "from_score": b_rec["priority_score"],
                "to_score": 0.0,
                "score_delta": round(-float(b_rec["priority_score"]), 2),
                "discharged_violations": b_rec["explicit_violations"],
                "proof_mechanism": "handler_removed_or_discharged_below_frontier",
            }
            counterfactual_transitions.append(cf_trans_abs)
            results.append(
                {
                    "ruleId": b_rule,
                    "level": "note",
                    "baselineState": "absent",
                    "message": {
                        "text": f"[RESOLVED] {bsym} (was {b_rec['k4_status']} score={b_rec['priority_score']:.2f})"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": b_rec["file_path"] or "unknown"},
                                "region": {"startLine": max(1, b_rec["start_line"]), "endLine": max(1, b_rec["end_line"])},
                            },
                            "logicalLocations": [{"fullyQualifiedName": bsym, "kind": "function"}],
                        }
                    ],
                    "properties": {
                        "counterfactual_transition": cf_trans_abs,
                    },
                }
            )

    # Also harvest any global `boundary_linker["linked_contracts"]` into `dag_nodes` / `dag_edges`
    if boundary_linker and isinstance(boundary_linker.get("linked_contracts"), list):
        for bl in boundary_linker["linked_contracts"][:50]:
            b_uri = str(bl.get("uri") or "")
            caller_s = str(bl.get("caller_symbol") or "")
            callee_s = str(bl.get("callee_symbol") or "")
            if b_uri and caller_s and callee_s:
                dag_nodes.setdefault(caller_s, {"id": caller_s, "label": {"text": f"{caller_s} ({bl.get('caller_file', '')})"}})
                dag_nodes.setdefault(callee_s, {"id": callee_s, "label": {"text": f"{callee_s} ({bl.get('callee_file', '')})"}})
                ekey = (caller_s, callee_s, b_uri)
                if ekey not in seen_dag_edges:
                    seen_dag_edges.add(ekey)
                    dag_edges.append(
                        {
                            "id": f"e{len(dag_edges) + 1}",
                            "sourceNodeId": caller_s,
                            "targetNodeId": callee_s,
                            "label": {"text": f"{b_uri} [{bl.get('marshalling', 'direct')}]"},
                        }
                    )

    run_obj: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "Hnuhound",
                "version": tool_version,
                "informationUri": "https://github.com/Fruit-Guardians/Hnuhound",
                "rules": list(rules_seen.values()),
            }
        },
        "results": results,
    }
    if cwe_taxa_seen:
        run_obj["taxonomies"] = [
            {
                "name": "CWE",
                "version": "4.15",
                "organization": "MITRE",
                "shortDescription": {"text": "The MITRE Common Weakness Enumeration"},
                "taxa": list(cwe_taxa_seen.values()),
            }
        ]
    if dag_nodes and dag_edges:
        run_obj["graphs"] = [
            {
                "description": {"text": "Cross-Language FFI & Cross-Process RPC/IPC BoundaryContract Provenance DAG"},
                "nodes": list(dag_nodes.values()),
                "edges": dag_edges,
            }
        ]
    if base_by_sym or patch_verification:
        run_obj["properties"] = {
            "counterfactual_patch_audit": {
                "patch_verification": patch_verification,
                "transitions_count": len(counterfactual_transitions),
                "transitions": counterfactual_transitions,
            }
        }

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run_obj],
    }
