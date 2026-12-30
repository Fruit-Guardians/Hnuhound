"""Tests for generalized sibling guard asymmetry detection (HTTP, RPC, Class Methods)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.chain_explain import build_scored_vulnerability_chains
from hnuhound.polyglot_v217 import export_sarif_v210
from hnuhound.java_parser import parse_java_file
from hnuhound.js_parser import parse_js_file
from hnuhound.python_parser import parse_python_file
from hnuhound.ranking import rank_and_enrich_nodes


def _scan_dir(root: Path):
    rel_files = []
    nodes = []
    for f in sorted(root.rglob("*")):
        if not f.is_file():
            continue
        rel = f.relative_to(root).as_posix()
        rel_files.append(rel)
        if f.suffix in {".js", ".ts", ".mjs", ".cjs"}:
            nodes.extend(parse_js_file(f, root))
        elif f.suffix == ".py":
            nodes.extend(parse_python_file(f, root))
        elif f.suffix == ".java":
            nodes.extend(parse_java_file(f, root))
    return rank_and_enrich_nodes(source_root=root, rel_files=rel_files, nodes=nodes)


class TestSiblingGuardAnomaly(unittest.TestCase):
    def test_express_http_missing_auth_and_public_exemptions(self) -> None:
        code = """\
const express = require('express');
const router = express.Router();
const { requireAuth } = require('./auth');
const db = require('./db');

router.post('/login', async (req, res) => {
  const token = await db.authenticate(req.body.user, req.body.pass);
  res.json({ token });
});

router.get('/health', (req, res) => {
  res.json({ ok: true });
});

router.get('/admin/users', requireAuth, async (req, res) => {
  const rows = await db.query('SELECT * FROM users');
  res.json(rows);
});

router.post('/admin/users', requireAuth, async (req, res) => {
  await db.insertUser(req.body);
  res.status(201).json({ ok: true });
});

router.put('/admin/users/:id', requireAuth, async (req, res) => {
  await db.updateUser(req.params.id, req.body);
  res.json({ ok: true });
});

router.delete('/admin/users/:id', async (req, res) => {
  await db.deleteUser(req.params.id);
  res.json({ deleted: true });
});

module.exports = router;
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "routes.js").write_text(code, encoding="utf-8")
            nodes, _shards, meta = _scan_dir(root)

            sib_meta = (meta.get("geometry_topology") or {}).get("sibling_guard_anomaly") or {}
            self.assertGreaterEqual(sib_meta.get("anomalies_found", 0), 1)

            flagged = [
                n for n in nodes
                if "sibling_missing_auth_guard" in (n.logic_verdict.get("explicit_violations") or [])
            ]
            self.assertEqual(len(flagged), 1, f"Expected exactly 1 flagged route, got {[n.symbol for n in flagged]}")
            target = flagged[0]
            self.assertIn("/admin/users/:id", target.symbol)
            self.assertEqual(target.logic_verdict.get("k4_status"), "MANIFEST_VIOLATED")
            self.assertGreaterEqual(target.priority_score, 85.0)
            self.assertIn("requireAuth", str((target.context.get("sibling_guard_anomaly") or {}).get("detail", "")))

            # Verify public routes were NOT flagged
            for n in nodes:
                if "/login" in n.symbol or "/health" in n.symbol:
                    self.assertNotIn("sibling_missing_auth_guard", n.logic_verdict.get("explicit_violations") or [])

            # Verify SARIF export maps sibling_missing_auth_guard -> CWE-862
            sarif = export_sarif_v210(nodes)
            rules = sarif["runs"][0]["tool"]["driver"]["rules"]
            rule_map = {r["id"]: r for r in rules}
            self.assertIn("sibling_missing_auth_guard", rule_map)
            rels = rule_map["sibling_missing_auth_guard"].get("relationships") or []
            self.assertTrue(any(r.get("target", {}).get("id") == "CWE-862" for r in rels), f"Missing CWE-862 in {rels}")

            # Verify chain_explain surfaces the sibling consensus detail
            chains = build_scored_vulnerability_chains(nodes, nodes, [], source_roots=[root], max_chains=5)
            joined = json.dumps(chains, ensure_ascii=False)
            self.assertIn("missing auth guard", joined)

    def test_express_global_router_use_auth_no_fp(self) -> None:
        code = """\
const express = require('express');
const router = express.Router();
const { requireAuth } = require('./auth');
const db = require('./db');

router.use(requireAuth);

router.get('/items', async (req, res) => {
  res.json(await db.listItems());
});

router.post('/items', async (req, res) => {
  await db.createItem(req.body);
  res.json({ ok: true });
});

router.put('/items/:id', async (req, res) => {
  await db.updateItem(req.params.id, req.body);
  res.json({ ok: true });
});

router.delete('/items/:id', async (req, res) => {
  await db.deleteItem(req.params.id);
  res.json({ ok: true });
});
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "protected.js").write_text(code, encoding="utf-8")
            nodes, _shards, _meta = _scan_dir(root)
            flagged = [
                n for n in nodes
                if "sibling_missing_auth_guard" in (n.logic_verdict.get("explicit_violations") or [])
            ]
            self.assertEqual(len(flagged), 0, f"Global router.use(requireAuth) should prevent FP: {[n.symbol for n in flagged]}")

    def test_python_flask_missing_auth_materializes_node(self) -> None:
        code = """\
from flask import Flask, request, jsonify
from flask_login import login_required

app = Flask(__name__)

@app.route('/health', methods=['GET'])
def health():
    return jsonify(ok=True)

@app.route('/admin/users', methods=['GET'])
@login_required
def list_users():
    return jsonify(users=db.list_users())

@app.route('/admin/users', methods=['POST'])
@login_required
def create_user():
    db.insert_user(request.json)
    return jsonify(ok=True)

@app.route('/admin/settings', methods=['PUT'])
@login_required
def update_settings():
    db.save_settings(request.json)
    return jsonify(ok=True)

@app.route('/admin/export', methods=['POST'])
def export_all_data():
    payload = db.dump_all_records(request.json)
    return jsonify(data=payload)
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "app.py").write_text(code, encoding="utf-8")
            nodes, _shards, _meta = _scan_dir(root)
            flagged = [
                n for n in nodes
                if "sibling_missing_auth_guard" in (n.logic_verdict.get("explicit_violations") or [])
            ]
            self.assertEqual(len(flagged), 1, f"Expected export_all_data to be flagged, got {[n.symbol for n in flagged]}")
            self.assertIn("export_all_data", flagged[0].symbol)
            self.assertEqual(flagged[0].logic_verdict.get("k4_status"), "MANIFEST_VIOLATED")
            self.assertGreaterEqual(flagged[0].priority_score, 85.0)

    def test_rpc_mcp_tool_missing_path_guard(self) -> None:
        code = """\
const fs = require('fs');
const path = require('path');

function assertSafePath(p) {
  const resolved = path.resolve('/workspace', p);
  if (!resolved.startsWith('/workspace')) throw new Error('blocked');
  return resolved;
}

mcpServer.registerTool('read_note', async (args) => {
  const safe = assertSafePath(args.file);
  return fs.readFileSync(safe, 'utf8');
});

mcpServer.registerTool('write_note', async (args) => {
  const safe = assertSafePath(args.file);
  fs.writeFileSync(safe, args.body);
  return { ok: true };
});

mcpServer.registerTool('delete_note', async (args) => {
  const safe = assertSafePath(args.file);
  fs.unlinkSync(safe);
  return { ok: true };
});

mcpServer.registerTool('export_note', async (args) => {
  return fs.readFileSync(args.file, 'utf8');
});
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "mcp_tools.js").write_text(code, encoding="utf-8")
            nodes, _shards, meta = _scan_dir(root)
            flagged = [
                n for n in nodes
                if "sibling_missing_path_guard" in (n.logic_verdict.get("explicit_violations") or [])
            ]
            self.assertEqual(len(flagged), 1, f"Expected export_note to be flagged, got {[n.symbol for n in flagged]}")
            self.assertIn("export_note", flagged[0].symbol)
            self.assertEqual(flagged[0].logic_verdict.get("k4_status"), "MANIFEST_VIOLATED")

            sarif = export_sarif_v210(nodes)
            rules = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
            self.assertIn("sibling_missing_path_guard", rules)
            rels = rules["sibling_missing_path_guard"].get("relationships") or []
            self.assertTrue(any(r.get("target", {}).get("id") == "CWE-22" for r in rels), f"Missing CWE-22 in {rels}")

    def test_python_class_method_missing_path_guard_is_latent(self) -> None:
        code = """\
import os

class DocumentStore:
    def __init__(self, root: str):
        self.root = root

    def _is_safe_path(self, rel: str) -> str:
        full = os.path.realpath(os.path.join(self.root, rel))
        if not full.startswith(os.path.realpath(self.root)):
            raise ValueError("traversal")
        return full

    def read_doc(self, rel: str) -> str:
        target = self._is_safe_path(rel)
        with open(target, "r", encoding="utf-8") as fh:
            return fh.read()

    def write_doc(self, rel: str, data: str) -> None:
        target = self._is_safe_path(rel)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(data)

    def delete_doc(self, rel: str) -> None:
        target = self._is_safe_path(rel)
        os.remove(target)

    def archive_doc(self, rel: str) -> bytes:
        with open(os.path.join(self.root, rel), "rb") as fh:
            return fh.read()
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "doc_store.py").write_text(code, encoding="utf-8")
            nodes, _shards, _meta = _scan_dir(root)
            flagged = [
                n for n in nodes
                if "sibling_missing_path_guard" in (n.logic_verdict.get("latent_violations") or [])
                or "sibling_missing_path_guard" in (n.logic_verdict.get("explicit_violations") or [])
            ]
            self.assertEqual(len(flagged), 1, f"Expected archive_doc to be flagged, got {[n.symbol for n in flagged]}")
            self.assertIn("archive_doc", flagged[0].symbol)
            self.assertEqual(flagged[0].logic_verdict.get("k4_status"), "LATENT_VIOLATED")

    def test_java_spring_controller_missing_preauthorize(self) -> None:
        code = """\
package com.example.web;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/admin")
public class AdminUserController {

    @GetMapping("/users")
    @PreAuthorize("hasRole('ADMIN')")
    public String listUsers() {
        return userRepo.findAll();
    }

    @PostMapping("/users")
    @PreAuthorize("hasRole('ADMIN')")
    public String createUser(@RequestBody String body) {
        return userRepo.save(body);
    }

    @PutMapping("/users/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public String updateUser(@PathVariable String id, @RequestBody String body) {
        return userRepo.update(id, body);
    }

    @DeleteMapping("/users/{id}")
    public String deleteUser(@PathVariable String id) {
        return userRepo.deleteById(id);
    }
}
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "AdminUserController.java").write_text(code, encoding="utf-8")
            nodes, _shards, _meta = _scan_dir(root)
            flagged = [
                n for n in nodes
                if "sibling_missing_auth_guard" in (n.logic_verdict.get("explicit_violations") or [])
            ]
            self.assertEqual(len(flagged), 1, f"Expected deleteUser to be flagged, got {[n.symbol for n in flagged]}")
            self.assertIn("deleteUser", flagged[0].symbol)
            self.assertEqual(flagged[0].logic_verdict.get("k4_status"), "MANIFEST_VIOLATED")


    def test_real_world_benign_flask_and_numeric_log_not_flagged(self) -> None:
        code = """\
import os, flask
from flask import Blueprint
bp = Blueprint("app", __name__)

@bp.route("/admin/users", methods=["GET"])
@login_required
def users():
    return db.query_users()

@bp.route("/admin/settings", methods=["POST"])
@login_required
def settings():
    return db.save_settings(flask.request.json)

@bp.route("/admin/jobs", methods=["POST"])
@login_required
def jobs():
    return db.create_job(flask.request.json)

@bp.route("/render/<path:filename>")
def render(filename):
    if filename not in ["login.html"] and not is_authenticated():
        return flask.redirect("/login")
    return flask.render_template(filename)

@bp.route("/robots.txt")
def robots():
    return flask.Response("User-agent: *\nDisallow: /", mimetype="text/plain")

@bp.route("/qr-redirector")
def qr_redirector():
    return flask.send_from_directory("static", "qr-redirector.html")

class LogApi:
    def read_a(self, rel: str):
        p = safe_join(self.root, rel)
        return open(p).read()

    def read_b(self, rel: str):
        p = safe_join(self.root, rel)
        return open(p).read()

    def get_log(self, offset: int = 0):
        path = os.path.join(self.userdir, "app.log")
        return open(path).readlines()[offset:]
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "app_bp.py").write_text(code, encoding="utf-8")
            nodes, _shards, meta = _scan_dir(root)
            sga = meta.get("geometry_topology", {}).get("sibling_guard_anomaly", {})
            self.assertEqual(sga.get("anomalies_found", 0), 0, f"Unexpected FP: {sga}")


    def test_express_centralized_mounted_routes_and_spring_self_service(self) -> None:
        js_code = """\
function configureApp(app) {
  app.get('/api/Recycles', recycles.blockRecycleItems());
  app.post('/api/Recycles', security.isAuthorized());
  app.get('/api/Recycles/:id', recycles.getRecycleItem());
  app.put('/api/Recycles/:id', security.denyAll());
  app.delete('/api/Recycles/:id', security.denyAll());
}
"""
        java_code = """\
@RestController
public class UserController {
    @DeleteMapping("/users")
    @PreAuthorize("@el.check('user:del')")
    public void deleteUser(Set<Long> ids) { userService.delete(ids); }

    @PutMapping("/users/resetPwd")
    @PreAuthorize("@el.check('user:resetPwd')")
    public void resetPwd(Set<Long> ids) { userService.resetPwd(ids); }

    @PutMapping("/users/roles")
    @PreAuthorize("@el.check('user:roles')")
    public void assignRoles(Long id) { userService.assignRoles(id); }

    @PutMapping("/center")
    public void centerUser(User u) {
        if (!u.getId().equals(SecurityUtils.getCurrentUserId())) throw new RuntimeException();
        userService.updateCenter(u);
    }
}
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "server.ts").write_text(js_code, encoding="utf-8")
            (root / "UserController.java").write_text(java_code, encoding="utf-8")
            nodes, _shards, meta = _scan_dir(root)
            sga = meta.get("geometry_topology", {}).get("sibling_guard_anomaly", {})
            syms = [f["symbol"] for f in sga.get("findings", [])]
            self.assertTrue(any("Recycles" in s for s in syms), f"Expected Recycles hit, got {syms}")
            self.assertFalse(any("centerUser" in s for s in syms), f"Self-service centerUser should not be flagged: {syms}")


if __name__ == "__main__":
    unittest.main()
