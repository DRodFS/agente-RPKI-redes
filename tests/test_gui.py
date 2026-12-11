"""Pruebas de la capa de servicio y de la interfaz gráfica (servidor HTTP local)."""
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from rpkiagent import gui, service

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VRPS = os.path.join(ROOT, "data", "sample_vrps.json")
ANN = os.path.join(ROOT, "data", "sample_announcements.csv")


def sample_alerts():
    findings, meta = service.run_audit(VRPS, ANN, "csv", {4: 24, 6: 48})
    return [f.to_dict() for f in findings], meta


class ServiceTests(unittest.TestCase):
    def test_run_audit_sample(self):
        alerts, meta = sample_alerts()
        self.assertEqual(len(alerts), 3)
        self.assertEqual(meta["findings_by_severity"]["alta"], 2)
        self.assertEqual(meta["coverage"]["vrps_as0_omitidas"], 1)

    def test_filters(self):
        alerts, _ = sample_alerts()
        self.assertEqual(len(service.filter_alerts(alerts, severities=["alta"])), 2)
        self.assertEqual(len(service.filter_alerts(alerts, family="IPv6")), 1)
        self.assertEqual(len(service.filter_alerts(alerts, asn=64500)), 1)
        self.assertEqual(len(service.filter_alerts(alerts, text="2001:db8")), 1)
        self.assertEqual(len(service.filter_alerts(alerts, severities=["info"], exact=True)), 1)

    def test_sort_directions(self):
        alerts, _ = sample_alerts()
        desc = service.sort_alerts(alerts, "asn", True)
        asc = service.sort_alerts(alerts, "asn", False)
        self.assertEqual([a["vrp"]["asn"] for a in desc], sorted((a["vrp"]["asn"] for a in alerts), reverse=True))
        self.assertEqual([a["vrp"]["asn"] for a in asc], sorted(a["vrp"]["asn"] for a in alerts))
        sev = service.sort_alerts(alerts, "severidad", True)
        self.assertEqual(sev[-1]["severity"], "info")

    def test_summary_and_by_as(self):
        alerts, meta = sample_alerts()
        s = service.summarize(alerts, meta)
        self.assertEqual(s["total"], 3)
        self.assertEqual(sum(n for _, n in s["diferencia"]), 3)
        rows = service.aggregate_by_as(alerts)
        self.assertEqual(sum(r["alertas"] for r in rows), 3)
        top = service.sort_as_rows(rows, "alertas", True)
        self.assertGreaterEqual(top[0]["alertas"], top[-1]["alertas"])

    def test_roundtrip_save_load(self):
        alerts, meta = sample_alerts()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.jsonl")
            service.save_results(alerts, meta, path)
            back, meta2, bad = service.load_results(path)
            self.assertEqual(len(back), 3)
            self.assertEqual(bad, 0)
            self.assertEqual(meta2["findings_by_severity"], meta["findings_by_severity"])

    def test_load_results_tolerates_bad_lines(self):
        alerts, meta = sample_alerts()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.jsonl")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("esto no es json\n")
                fh.write(json.dumps(alerts[0]) + "\n")
                fh.write("{}\n")
            back, meta2, bad = service.load_results(path)
            self.assertEqual(len(back), 1)
            self.assertEqual(bad, 2)
            self.assertIsNone(meta2)

    def test_exports(self):
        alerts, _ = sample_alerts()
        csv_text = "".join(service.alerts_csv_lines(alerts))
        self.assertEqual(len(csv_text.strip().splitlines()), 4)
        roas = "".join(service.roas_csv_lines(alerts)).strip().splitlines()
        self.assertGreater(len(roas), 1)

    def test_csv_injection_is_neutralised(self):
        alerts, _ = sample_alerts()
        alerts[0]["vrp"]["ta"] = "=HYPERLINK(\"http://x\")"
        text = "".join(service.alerts_csv_lines(alerts))
        for line in text.splitlines()[1:]:
            for cell in line.split(","):
                self.assertFalse(cell.startswith("="), cell)

    def test_normalize_path(self):
        self.assertEqual(service.normalize_path('  "/tmp/x.json"  '), "/tmp/x.json")
        self.assertEqual(service.normalize_path(""), "")
        # Sin /mnt/c la ruta de Windows se deja intacta (no se le antepone la carpeta actual).
        real = os.path.isdir
        os.path.isdir = lambda p: False if p == "/mnt/c" else real(p)
        try:
            self.assertEqual(service.normalize_path(r"C:\Users\juan\datos.csv"), r"C:\Users\juan\datos.csv")
            os.path.isdir = lambda p: True if p == "/mnt/c" else real(p)
            self.assertEqual(service.normalize_path(r"C:\Users\juan\datos.csv"), "/mnt/c/Users/juan/datos.csv")
        finally:
            os.path.isdir = real

    def test_audit_errors_are_friendly(self):
        with self.assertRaises(service.AuditError):
            service.run_audit("/no/existe.json", ANN, "csv", {4: 24, 6: 48})


class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = gui.make_server(0)
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.token = cls.srv.token

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def call(self, path, body=None, token=True, host=None):
        headers = {}
        if token:
            headers["X-Token"] = self.token
        if host:
            headers["Host"] = host
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read(), e.headers

    def jcall(self, *a, **k):
        st, raw, _ = self.call(*a, **k)
        return st, json.loads(raw)

    def test_01_index_has_token_and_csp(self):
        st, raw, hdr = self.call("/", token=False)
        self.assertEqual(st, 200)
        html = raw.decode()
        self.assertIn(self.token, html)
        self.assertNotIn("__TOKEN__", html)
        self.assertNotIn("__VERSION__", html)
        self.assertIn("default-src 'none'", hdr["Content-Security-Policy"])

    def test_02_rejects_bad_token_and_host(self):
        st, _ = self.jcall("/api/status", token=False)
        self.assertEqual(st, 403)
        st, _ = self.jcall("/api/status", host="evil.example.com")
        self.assertEqual(st, 403)
        st, _ = self.jcall("/api/status", host=f"127.0.0.1.evil.com:{self.port}")
        self.assertEqual(st, 403)
        st, _ = self.jcall("/api/status")
        self.assertEqual(st, 200)

    def test_03_no_results_yet(self):
        st, body = self.jcall("/api/alerts")
        self.assertEqual(st, 409)
        self.assertIn("error", body)

    def test_04_validation_errors(self):
        st, body = self.jcall("/api/run", {"vrps": "/no/existe", "announcements": ANN})
        self.assertEqual(st, 400)
        st, body = self.jcall("/api/run", {"vrps": VRPS, "announcements": ANN, "cap_v4": 99})
        self.assertEqual(st, 400)
        st, body = self.jcall("/api/open", {"path": "/no/existe.jsonl"})
        self.assertEqual(st, 400)

    def wait_done(self):
        for _ in range(100):
            st, s = self.jcall("/api/status")
            if s["state"] != "running":
                return s
            time.sleep(0.1)
        self.fail("el trabajo no terminó")

    def test_05_run_then_query(self):
        st, body = self.jcall("/api/sample")
        self.assertEqual(st, 200)
        st, _ = self.jcall("/api/run", {"vrps": body["vrps"], "announcements": body["announcements"],
                                        "format": "csv", "cap_v4": 24, "cap_v6": 48, "save": False})
        self.assertEqual(st, 202)
        s = self.wait_done()
        self.assertEqual(s["state"], "done", s)
        self.assertEqual(s["total_alerts"], 3)
        self.assertIsNone(s["saved_to"])

        st, summ = self.jcall("/api/summary")
        self.assertEqual(summ["total"], 3)
        self.assertEqual(summ["severidad"]["alta"], 2)

        st, page = self.jcall("/api/alerts?severidad=alta&orden=asn&dir=asc")
        self.assertEqual(page["total"], 2)
        asns = [a["vrp"]["asn"] for a in page["items"]]
        self.assertEqual(asns, sorted(asns))
        st, page2 = self.jcall("/api/alerts?severidad=alta&orden=asn&dir=desc")
        self.assertEqual([a["vrp"]["asn"] for a in page2["items"]], sorted(asns, reverse=True))

        st, bad = self.jcall("/api/alerts?severidad=critica")
        self.assertEqual(st, 400)
        st, bad = self.jcall("/api/alerts?asn=abc")
        self.assertEqual(st, 400)
        st, ok = self.jcall("/api/alerts?asn=AS64500")
        self.assertEqual(ok["total"], 1)

        aid = page["items"][0]["alert_id"]
        st, detail = self.jcall("/api/alert?id=" + aid)
        self.assertEqual(st, 200)
        self.assertIn("suggested_roas", detail)
        st, _ = self.jcall("/api/alert?id=noexiste")
        self.assertEqual(st, 404)

        st, byas = self.jcall("/api/by_as?q=64500")
        self.assertEqual(byas["total"], 1)

    def test_06_downloads(self):
        st, raw, hdr = self.call("/api/download?tipo=csv&severidad=alta")
        self.assertEqual(st, 200)
        self.assertEqual(len(raw.decode().strip().splitlines()), 3)
        self.assertIn("attachment", hdr["Content-Disposition"])
        st, raw, _ = self.call("/api/download?tipo=jsonl")
        self.assertEqual(st, 200)
        lines = [json.loads(x) for x in raw.decode().splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 3)
        st, raw, _ = self.call(f"/api/download?tipo=roas&t={self.token}", token=False)
        self.assertEqual(st, 200)
        st, raw, _ = self.call("/api/download?tipo=roas", token=False)
        self.assertEqual(st, 403)
        st, _ = self.jcall("/api/download?tipo=exe")
        self.assertEqual(st, 400)

    def test_07_save_and_reopen(self):
        with tempfile.TemporaryDirectory() as d:
            ann = os.path.join(d, "anuncios.csv")
            with open(ANN, encoding="utf-8") as src, open(ann, "w", encoding="utf-8") as dst:
                dst.write(src.read())
            st, _ = self.jcall("/api/run", {"vrps": VRPS, "announcements": ann, "save": True})
            self.assertEqual(st, 202)
            s = self.wait_done()
            self.assertEqual(s["state"], "done", s)
            saved = s["saved_to"]
            self.assertTrue(saved and os.path.isfile(saved))
            self.assertTrue(os.path.isfile(saved + ".meta.json"))
            st, _ = self.jcall("/api/open", {"path": saved})
            self.assertEqual(st, 202)
            s = self.wait_done()
            self.assertEqual(s["state"], "done", s)
            self.assertEqual(s["total_alerts"], 3)
            st, summ = self.jcall("/api/summary")
            self.assertIsNotNone(summ["meta"])

    def test_08_run_error_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "v.json")
            with open(bad, "w", encoding="utf-8") as fh:
                fh.write("{no es json")
            st, _ = self.jcall("/api/run", {"vrps": bad, "announcements": ANN, "save": False})
            self.assertEqual(st, 202)
            s = self.wait_done()
            self.assertEqual(s["state"], "error")
            self.assertTrue(s["error"])

    def test_09_ls(self):
        st, body = self.jcall("/api/ls?path=" + urllib.request.quote(ROOT))
        self.assertEqual(st, 200)
        names = [e["name"] for e in body["entries"]]
        self.assertIn("data", names)
        st, _ = self.jcall("/api/ls?path=/no/existe/carpeta")
        self.assertEqual(st, 404)


if __name__ == "__main__":
    unittest.main()
