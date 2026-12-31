"""Unit and integration tests for the sink-independent AuthZ & Ownership Consistency Matrix."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.authz_matrix import analyze_authz_consistency_matrix
from hnuhound.cli import run_preprocess, write_outputs


class TestAuthzConsistencyMatrix(unittest.TestCase):
    def test_js_socketio_missing_auth_and_public_exempt(self) -> None:
        code = """
const { checkLogin } = require("../util");
module.exports = (socket) => {
    socket.on("addMonitor", async (monitor, cb) => {
        checkLogin(socket);
        await saveMonitor(monitor, socket.userID);
        cb({ ok: true });
    });
    socket.on("editMonitor", async (monitor, cb) => {
        checkLogin(socket);
        await updateMonitor(monitor, socket.userID);
        cb({ ok: true });
    });
    socket.on("deleteMonitor", async (monitorID, cb) => {
        checkLogin(socket);
        await removeMonitor(monitorID, socket.userID);
        cb({ ok: true });
    });
    socket.on("login", async (creds, cb) => {
        cb({ ok: true });
    });
    socket.on("exportMonitorConfig", async (monitorID, cb) => {
        const cfg = await loadConfig(monitorID);
        cb({ ok: true, cfg });
    });
};
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rel = "server/socket-handlers/monitor-handler.js"
            fp = root / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(code, encoding="utf-8")

            summary, promoted = analyze_authz_consistency_matrix(root, [rel])
            self.assertEqual(summary["total_endpoints"], 5)
            self.assertEqual(summary["public_exempt_endpoints"], 1)
            self.assertEqual(summary["anomaly_count"], 1)
            anom = summary["anomalies"][0]
            self.assertEqual(anom["anomaly_type"], "authz_missing_auth_vs_siblings")
            self.assertEqual(anom["cwe"], "CWE-862")
            self.assertEqual(anom["handler_name"], "exportMonitorConfig")
            self.assertEqual(len(promoted), 1)
            self.assertIn("authz_missing_auth_vs_siblings", promoted[0].signals)

    def test_express_missing_ownership_idor_cwe639(self) -> None:
        code = """
const express = require("express");
const router = express.Router();

router.get("/api/orders/:id", requireAuth, async (req, res) => {
    const order = await db.query("SELECT * FROM orders WHERE id = ? AND user_id = ?", [req.params.id, req.user.id]);
    res.json(order);
});

router.put("/api/orders/:id", requireAuth, async (req, res) => {
    const order = await Order.findById(req.params.id);
    if (order.user_id !== req.user.id) return res.status(403).end();
    await order.save();
    res.json(order);
});

router.delete("/api/orders/:id", requireAuth, async (req, res) => {
    const order = await Order.findById(req.params.id);
    await order.destroy();
    res.json({ ok: true });
});

router.post("/api/orders", requireAuth, async (req, res) => {
    const order = await Order.create({ ...req.body, user_id: req.user.id });
    res.json(order);
});
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rel = "routes/orders.js"
            fp = root / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(code, encoding="utf-8")

            summary, promoted = analyze_authz_consistency_matrix(root, [rel])
            idor_anoms = [a for a in summary["anomalies"] if a["anomaly_type"] == "authz_missing_ownership_idor"]
            self.assertEqual(len(idor_anoms), 1)
            self.assertEqual(idor_anoms[0]["cwe"], "CWE-639")
            self.assertIn("DELETE /api/orders/:id", idor_anoms[0]["handler_name"])
            self.assertTrue(idor_anoms[0]["mutating"])
            self.assertEqual(len(promoted), 1)

    def test_python_flask_missing_role_vs_siblings_cwe863(self) -> None:
        code = """
import flask
bp = flask.Blueprint("admin", __name__)

@bp.route("/admin/users/delete", methods=["POST"])
@login_required("ADMIN")
def delete_user():
    return "ok"

@bp.route("/admin/users/ban", methods=["POST"])
@login_required("ADMIN")
def ban_user():
    return "ok"

@bp.route("/admin/settings/reset", methods=["POST"])
@login_required("ADMIN")
def reset_settings():
    return "ok"

@bp.route("/admin/settings/update", methods=["POST"])
@login_required
def update_settings():
    return "ok"

@bp.route("/robots.txt", methods=["GET"])
def robots():
    return "User-agent: *"
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rel = "app/admin_bp.py"
            fp = root / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(code, encoding="utf-8")

            summary, _ = analyze_authz_consistency_matrix(root, [rel])
            role_anoms = [a for a in summary["anomalies"] if a["anomaly_type"] == "authz_missing_role_vs_siblings"]
            self.assertEqual(len(role_anoms), 1)
            self.assertEqual(role_anoms[0]["cwe"], "CWE-863")
            self.assertIn("update_settings", role_anoms[0]["handler_name"])
            # /robots.txt must be public-exempt and never flagged
            self.assertFalse(any("robots" in a["handler_name"] for a in summary["anomalies"]))

    def test_php_action_guard_inheritance_zero_fp(self) -> None:
        code = """<?php
class Edit extends Base implements ActionInterface
{
    public function waitingComment() {
        $coid = $this->request->get('coid');
        $this->mark($coid, 'waiting');
    }
    public function spamComment() {
        $coid = $this->request->get('coid');
        $this->mark($coid, 'spam');
    }
    public function deleteComment() {
        $coid = $this->request->get('coid');
        $this->delete($coid);
    }
    public function action() {
        $this->user->pass('contributor');
        $this->on($this->request->is('do=waiting'))->waitingComment();
        $this->on($this->request->is('do=spam'))->spamComment();
        $this->on($this->request->is('do=delete'))->deleteComment();
    }
}
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rel = "var/Widget/Comments/Edit.php"
            fp = root / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(code, encoding="utf-8")

            summary, _ = analyze_authz_consistency_matrix(root, [rel])
            self.assertEqual(summary["total_endpoints"], 3)
            self.assertEqual(summary["auth_guarded_endpoints"], 3)
            self.assertEqual(summary["anomaly_count"], 0)

    def test_go_public_allowlist_and_helper_resolution(self) -> None:
        acl_code = """package api
var PublicMethods = map[string]struct{}{
    "/demo.api.ItemService/GetPublicItem": {},
}
"""
        svc_code = """package api
import "context"

func (s *APIService) ensureItemOwner(ctx context.Context, id string) error {
    user, err := s.fetchCurrentUser(ctx)
    if err != nil { return err }
    if item.CreatorID != user.ID { return errForbidden }
    return nil
}

func (s *APIService) GetPublicItem(ctx context.Context, req *GetItemRequest) (*Item, error) {
    return s.Store.Get(ctx, req.Name)
}

func (s *APIService) UpdateItem(ctx context.Context, req *UpdateItemRequest) (*Item, error) {
    if err := s.ensureItemOwner(ctx, req.Name); err != nil { return nil, err }
    return s.Store.Update(ctx, req.Name)
}

func (s *APIService) DeleteItem(ctx context.Context, req *DeleteItemRequest) (*Empty, error) {
    if err := s.ensureItemOwner(ctx, req.Name); err != nil { return nil, err }
    return s.Store.Delete(ctx, req.Name)
}

func (s *APIService) ArchiveItem(ctx context.Context, req *ArchiveItemRequest) (*Empty, error) {
    user, err := s.fetchCurrentUser(ctx)
    if err != nil || user == nil { return nil, errUnauth }
    return s.Store.Archive(ctx, req.Name)
}
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "server/api").mkdir(parents=True, exist_ok=True)
            (root / "server/api/acl_config.go").write_text(acl_code, encoding="utf-8")
            (root / "server/api/item_service.go").write_text(svc_code, encoding="utf-8")

            summary, _ = analyze_authz_consistency_matrix(
                root, ["server/api/acl_config.go", "server/api/item_service.go"]
            )
            # GetPublicItem is allowlisted; UpdateItem & DeleteItem use helper; ArchiveItem misses ownership!
            self.assertEqual(summary["public_exempt_endpoints"], 1)
            idor = [a for a in summary["anomalies"] if a["anomaly_type"] == "authz_missing_ownership_idor"]
            self.assertEqual(len(idor), 1)
            self.assertIn("ArchiveItem", idor[0]["handler_name"])
            self.assertFalse(any("GetPublicItem" in a["handler_name"] for a in summary["anomalies"]))

    def test_end_to_end_pipeline_and_artifacts(self) -> None:
        code = """
const express = require("express");
const router = express.Router();

router.post("/api/keys/create", requireAuth, (req, res) => res.json({ ok: true }));
router.post("/api/keys/rotate", requireAuth, (req, res) => res.json({ ok: true }));
router.delete("/api/keys/:id", requireAuth, (req, res) => res.json({ ok: true }));
router.post("/api/keys/revoke-all", (req, res) => res.json({ ok: true }));
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            out_dir = Path(td) / "out"
            fp = root / "routes/keys.js"
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(code, encoding="utf-8")

            res = run_preprocess(root, top_k=10)
            written = write_outputs(res, out_dir)
            self.assertIn("authz_matrix.json", written)
            az_file = json.loads((out_dir / "authz_matrix.json").read_text(encoding="utf-8"))
            self.assertEqual(az_file["anomaly_count"], 1)
            self.assertTrue(any("authz_missing_auth_vs_siblings" in n.signals for n in res["nodes"]))
            md = (out_dir / "report.md").read_text(encoding="utf-8")
            self.assertIn("AuthZ & Resource-Ownership Consistency Matrix", md)
            self.assertIn("POST /api/keys/revoke-all", md)


if __name__ == "__main__":
    unittest.main()
