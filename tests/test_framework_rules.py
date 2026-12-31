"""Unit and end-to-end tests for Direction 2 framework-specific sinks, sources, and K3 rules."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import run_preprocess
from hnuhound.polyglot.framework_rules import detect_framework_k3_violations


class TestFrameworkK3Rules(unittest.TestCase):
    # ------------------------------------------------------------------
    # 1. Framework SSTI & Expression Injection
    # ------------------------------------------------------------------
    def test_js_ssti_positive_and_guarded(self) -> None:
        vuln = """
        app.post('/preview', (req, res) => {
            const html = ejs.render(req.body.tpl, { user: req.user });
            res.send(html);
        });
        """
        viols = detect_framework_k3_violations(vuln, ["template_ssti"], is_exposed_entry=True)
        self.assertIn("js_ssti_template_injection", viols)

        safe_literal = """
        app.get('/hello', (req, res) => {
            res.send(ejs.render('<h1>Hello <%= name %></h1>', { name: req.query.name }));
        });
        """
        self.assertNotIn(
            "js_ssti_template_injection",
            detect_framework_k3_violations(safe_literal, ["template_ssti"], is_exposed_entry=True),
        )

    def test_java_ssti_el_positive_and_guarded(self) -> None:
        vuln = """
        @PostMapping("/eval")
        public Object evalExpr(@RequestParam String expr) {
            return MVEL.eval(expr);
        }
        """
        viols = detect_framework_k3_violations(vuln, ["deserialization_reflect"], is_exposed_entry=True)
        self.assertIn("java_ssti_or_el_injection", viols)

        safe = """
        public Object evalSafe(String expr) {
            // Protected by SecureASTCustomizer sandbox
            SecureASTCustomizer customizer = new SecureASTCustomizer();
            return new GroovyShell().evaluate(expr);
        }
        """
        self.assertNotIn(
            "java_ssti_or_el_injection",
            detect_framework_k3_violations(safe, ["deserialization_reflect"], is_exposed_entry=True),
        )

    def test_php_and_go_ssti(self) -> None:
        php_vuln = """
        public function preview() {
            $tpl = $_POST['template'];
            return $this->twig->createTemplate($tpl)->render([]);
        }
        """
        self.assertIn(
            "php_ssti_template_injection",
            detect_framework_k3_violations(php_vuln, ["template_ssti"], is_exposed_entry=True),
        )

        go_vuln = """
        func RenderHandler(w http.ResponseWriter, r *http.Request) {
            tplStr := r.FormValue("tpl")
            t, _ := template.New("user").Parse(tplStr)
            t.Execute(w, nil)
        }
        """
        self.assertIn(
            "go_ssti_template_injection",
            detect_framework_k3_violations(go_vuln, ["go_ssti"], is_exposed_entry=True),
        )

    # ------------------------------------------------------------------
    # 2. Framework Unsafe Deserialization Variants
    # ------------------------------------------------------------------
    def test_deserialization_variants_python_js_java_php(self) -> None:
        py_vuln = "def load_model(path):\n    return joblib.load(path)\n"
        self.assertIn(
            "python_unsafe_deserialization",
            detect_framework_k3_violations(py_vuln, ["deserialization_reflect"]),
        )

        js_vuln = "function parseCfg(raw) { return yaml.load(raw); }"
        self.assertIn(
            "js_unsafe_deserialization",
            detect_framework_k3_violations(js_vuln, ["prototype_deser"]),
        )
        js_safe = "function parseCfg(raw) { return yaml.load(raw, { schema: yaml.JSON_SCHEMA }); }"
        self.assertNotIn(
            "js_unsafe_deserialization",
            detect_framework_k3_violations(js_safe, ["prototype_deser"]),
        )

        java_vuln = "public Object loadXml(String xml) { XStream xs = new XStream(); return xs.fromXML(xml); }"
        self.assertIn(
            "java_unsafe_deserialization_framework",
            detect_framework_k3_violations(java_vuln, ["deserialization_reflect"]),
        )
        java_safe = """
        public Object loadXml(String xml) {
            XStream xs = new XStream();
            XStream.setupDefaultSecurity(xs);
            return xs.fromXML(xml);
        }
        """
        self.assertNotIn(
            "java_unsafe_deserialization_framework",
            detect_framework_k3_violations(java_safe, ["deserialization_reflect"]),
        )

        php_vuln = "function loadSession($cookie) { return unserialize($cookie); }"
        self.assertIn(
            "php_unsafe_deserialization",
            detect_framework_k3_violations(php_vuln, ["deserialization"]),
        )
        php_safe = "function loadSession($cookie) { return unserialize($cookie, ['allowed_classes' => false]); }"
        self.assertNotIn(
            "php_unsafe_deserialization",
            detect_framework_k3_violations(php_safe, ["deserialization"]),
        )

    # ------------------------------------------------------------------
    # 3. SSRF & Open Redirect (gated on external input + guard absence)
    # ------------------------------------------------------------------
    def test_ssrf_and_open_redirect_precision(self) -> None:
        js_ssrf = """
        app.post('/webhook', async (req, res) => {
            const target = req.body.url;
            const resp = await axios.get(target);
            res.json(resp.data);
        });
        """
        self.assertIn(
            "framework_ssrf_unvalidated_url",
            detect_framework_k3_violations(js_ssrf, ["ssrf_network"], is_exposed_entry=True),
        )

        js_ssrf_guarded = """
        app.post('/webhook', async (req, res) => {
            const target = req.body.url;
            if (isPrivateIP(target)) return res.status(403).end();
            const resp = await axios.get(target);
            res.json(resp.data);
        });
        """
        self.assertNotIn(
            "framework_ssrf_unvalidated_url",
            detect_framework_k3_violations(js_ssrf_guarded, ["ssrf_network"], is_exposed_entry=True),
        )

        js_relative_fetch = """
        app.get('/items', async (req, res) => {
            const id = req.query.id;
            const resp = await fetch(`/api/items/${id}`);
            res.json(resp);
        });
        """
        self.assertNotIn(
            "framework_ssrf_unvalidated_url",
            detect_framework_k3_violations(js_relative_fetch, ["ssrf_network"], is_exposed_entry=True),
        )

        py_redirect = """
        def login_done():
            nxt = request.args.get('next')
            return redirect(nxt)
        """
        self.assertIn(
            "framework_open_redirect",
            detect_framework_k3_violations(py_redirect, ["ssrf_xxe_network"], is_exposed_entry=True),
        )

        py_redirect_safe = """
        def login_done():
            nxt = request.args.get('next')
            if not is_safe_url(nxt):
                return redirect('/')
            return redirect(nxt)
        """
        self.assertNotIn(
            "framework_open_redirect",
            detect_framework_k3_violations(py_redirect_safe, ["ssrf_xxe_network"], is_exposed_entry=True),
        )

    # ------------------------------------------------------------------
    # 4. ORM Raw Query SQL Injection
    # ------------------------------------------------------------------
    def test_orm_raw_sql_across_languages(self) -> None:
        js_sqli = "async function search(req) { return knex.raw(`SELECT * FROM users WHERE name = '${req.query.q}'`); }"
        self.assertIn(
            "js_orm_raw_sql_injection",
            detect_framework_k3_violations(js_sqli, ["sql_nosql_query"], is_exposed_entry=True),
        )

        go_sqli = 'func Search(db *gorm.DB, q string) { db.Where(fmt.Sprintf("name = \'%s\'", q)).Find(&users) }'
        self.assertIn(
            "go_orm_raw_sql_injection",
            detect_framework_k3_violations(go_sqli, ["go_sql_injection"]),
        )

        java_mybatis = '@Select("SELECT * FROM users ORDER BY ${sortCol}") List<User> list(String sortCol);'
        self.assertIn(
            "java_orm_raw_sql_injection",
            detect_framework_k3_violations(java_mybatis, ["sql_provider"]),
        )

        php_laravel = "function search($request) { return User::whereRaw('email = ' . $request->input('email'))->get(); }"
        self.assertIn(
            "php_orm_raw_sql_injection",
            detect_framework_k3_violations(php_laravel, ["sql_query"], is_exposed_entry=True),
        )

    # ------------------------------------------------------------------
    # 5. Cross-Language Zip-Slip & Unrestricted File Upload
    # ------------------------------------------------------------------
    def test_zip_slip_and_php_upload(self) -> None:
        py_tar_vuln = "def unpack(fp, dst):\n    with tarfile.open(fp) as tf:\n        tf.extractall(dst)\n"
        self.assertIn(
            "python_archive_zip_slip",
            detect_framework_k3_violations(py_tar_vuln, ["path_file_zip"]),
        )
        py_tar_safe = "def unpack(fp, dst):\n    with tarfile.open(fp) as tf:\n        tf.extractall(dst, filter='data')\n"
        self.assertNotIn(
            "python_archive_zip_slip",
            detect_framework_k3_violations(py_tar_safe, ["path_file_zip"]),
        )

        go_zip_vuln = """
        func Unzip(src, dest string) error {
            r, _ := zip.OpenReader(src)
            for _, f := range r.File {
                fpath := filepath.Join(dest, f.Name)
                os.Create(fpath)
            }
            return nil
        }
        """
        self.assertIn(
            "go_archive_zip_slip",
            detect_framework_k3_violations(go_zip_vuln, ["go_zip_slip"]),
        )

        php_upload_vuln = """
        function uploadAvatar() {
            $dst = '/var/www/uploads/' . $_FILES['file']['name'];
            move_uploaded_file($_FILES['file']['tmp_name'], $dst);
        }
        """
        self.assertIn(
            "php_unrestricted_file_upload",
            detect_framework_k3_violations(php_upload_vuln, ["path_file_upload"]),
        )

        php_upload_safe = """
        function uploadAvatar() {
            $ext = pathinfo($_FILES['file']['name'], PATHINFO_EXTENSION);
            if (!in_array($ext, ['png', 'jpg'], true)) return;
            move_uploaded_file($_FILES['file']['tmp_name'], '/var/www/uploads/' . uniqid() . '.' . $ext);
        }
        """
        self.assertNotIn(
            "php_unrestricted_file_upload",
            detect_framework_k3_violations(php_upload_safe, ["path_file_upload"]),
        )

    # ------------------------------------------------------------------
    # 6. End-to-end Pipeline Integration Test
    # ------------------------------------------------------------------
    def test_e2e_pipeline_surfaces_framework_violations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "server.js").write_text(
                """
const express = require('express');
const ejs = require('ejs');
const axios = require('axios');
const app = express();

function renderPreview(req, res) {
    const out = ejs.render(req.body.template, { title: 'Hi' });
    res.send(out);
}

async function fetchWebhook(req, res) {
    const target = req.body.webhookUrl;
    const r = await axios.get(target);
    res.json(r.data);
}

app.post('/preview', renderPreview);
app.post('/webhook', fetchWebhook);
""",
                encoding="utf-8",
            )
            (root / "upload.php").write_text(
                """<?php
class UploadController {
    public function upload() {
        $target = '/uploads/' . $_FILES['avatar']['name'];
        move_uploaded_file($_FILES['avatar']['tmp_name'], $target);
    }
}
""",
                encoding="utf-8",
            )
            res = run_preprocess([root], top_k=10)
            nodes = res["nodes"]
            all_viols = {
                v
                for n in nodes
                for v in ((n.logic_verdict or {}).get("explicit_violations") or [])
            }
            self.assertIn("js_ssti_template_injection", all_viols)
            self.assertIn("framework_ssrf_unvalidated_url", all_viols)
            self.assertIn("php_unrestricted_file_upload", all_viols)


    def test_blind_repo_fp_regressions(self) -> None:
        # 1. PHP method definition & method call `->unserialize(...)` must NOT fire php_unsafe_deserialization
        php_method_def = "private function unserialize(&$event) { $event['data'] = json_decode($event['data'], true); }"
        self.assertNotIn(
            "php_unsafe_deserialization",
            detect_framework_k3_violations(php_method_def, ["deserialization"]),
        )
        php_method_call = "public function execute() { $job = new Job(); $job->unserialize($payload); }"
        self.assertNotIn(
            "php_unsafe_deserialization",
            detect_framework_k3_violations(php_method_call, ["deserialization"]),
        )

        # 2. Go Flamego c.Redirect(subURL+path.Clean(r.URL.EscapedPath()), http.StatusFound) must NOT fire
        go_flamego_redir = """
        func Localizer(c flamego.Context) {
            r := c.Request().Request
            if r.URL.Query().Get("lang") != "" {
                c.Redirect(subURL+path.Clean(r.URL.EscapedPath()), http.StatusFound)
            }
        }
        """
        self.assertNotIn(
            "framework_open_redirect",
            detect_framework_k3_violations(go_flamego_redir, ["go_open_redirect"]),
        )

        # 3. Go PostgreSQL setval sequence maintenance must NOT fire go_orm_raw_sql_injection
        go_setval = '''db.Exec(fmt.Sprintf(`SELECT setval('%s', COALESCE((SELECT MAX(id)+1 FROM "%s"), 1), false)`, seqName, rawTableName))'''
        self.assertNotIn(
            "go_orm_raw_sql_injection",
            detect_framework_k3_violations(go_setval, ["go_sql_injection"]),
        )


if __name__ == "__main__":
    unittest.main()
