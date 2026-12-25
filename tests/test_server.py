"""HTTP-level tests for the local PveMigrate server."""

from __future__ import annotations

import http.client
import json
import threading
import time
import unittest

from pvemigrate import __version__
from pvemigrate.server import create_server
from tests.test_migration import MigrationTestBase, TOKEN_ID, TOKEN_SECRET


class ServerTests(MigrationTestBase):
    def setUp(self):
        super().setUp()
        self.source = self.default_source()
        self.target = self.default_target()
        self.start_servers(self.source, self.target)
        self.server = create_server("127.0.0.1", 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()

    def tearDown(self):
        try:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=3)
        finally:
            super().tearDown()

    def raw(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
        finally:
            conn.close()

    def post_json(self, path, payload, headers=None):
        merged = {"Content-Type": "application/json"}
        if headers:
            merged.update(headers)
        return self.raw("POST", path, json.dumps(payload).encode("utf-8"), merged)

    def json_body(self, data):
        return json.loads(data.decode("utf-8"))

    def test_static_files_have_security_headers_and_block_traversal(self):
        status, headers, body = self.raw("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers["content-type"])
        self.assertIn("default-src 'self'", headers["content-security-policy"])
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertIn(b"PveMigrate", body)

        for path, expected_type in (
            ("/static/app.js", "text/javascript"),
            ("/static/styles.css", "text/css"),
            ("/static/fonts/archivo-latin-var.woff2", "font/woff2"),
            ("/static/favicon.svg", "image/svg+xml"),
        ):
            status, headers, body = self.raw("GET", path)
            self.assertEqual(status, 200, path)
            self.assertIn(expected_type, headers["content-type"], path)
            self.assertTrue(body, path)

        for path in (
            "/static/../pvemigrate/server.py",
            "/static/%2e%2e/server.py",
            "/static/..%2f..%2fREADME.md",
            "/static/does-not-exist.js",
            "/no-such-page",
        ):
            status, _, body = self.raw("GET", path)
            self.assertEqual(status, 404, path)
            self.assertNotIn(b"class RequestHandler", body)

        # HEAD returns headers but no body.
        status, headers, body = self.raw("HEAD", "/")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertGreater(int(headers["content-length"]), 1000)

    def test_health_and_probe_roundtrip(self):
        status, headers, body = self.raw("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertIn("content-security-policy", headers)
        self.assertEqual(self.json_body(body), {"ok": True, "version": __version__})

        status, _, body = self.post_json("/api/probe", {"side": self.cfg(self.source)})
        self.assertEqual(status, 200)
        probe = self.json_body(body)
        self.assertEqual(probe["topology"], "cluster")
        self.assertEqual(probe["node_count"], 2)
        self.assertEqual(probe["guest_count"], 3)
        self.assertEqual(probe["version"], "8.3.2")

        status, _, body = self.post_json("/api/probe", {"side": self.cfg(self.target, mode="token")})
        self.assertEqual(status, 200)
        probe = self.json_body(body)
        self.assertEqual(probe["topology"], "single")
        self.assertEqual(probe["node_count"], 1)

    def test_validation_and_request_guards(self):
        status, _, body = self.raw("POST", "/api/probe", b"{}", {"Content-Type": "text/plain"})
        self.assertEqual(status, 415)
        self.assertEqual(self.json_body(body)["error"]["code"], "unsupported_media_type")

        status, _, body = self.post_json("/api/probe", {})
        self.assertEqual(status, 400)
        self.assertEqual(self.json_body(body)["error"]["code"], "invalid_request")

        status, _, body = self.raw(
            "POST", "/api/probe", b"not json", {"Content-Type": "application/json"}
        )
        self.assertEqual(status, 400)
        self.assertEqual(self.json_body(body)["error"]["code"], "invalid_request")

        good = json.dumps({"side": self.cfg(self.source)}).encode("utf-8")

        # DNS-rebinding style Host header is rejected on a loopback server.
        status, _, body = self.raw(
            "POST", "/api/probe", good, {"Content-Type": "application/json", "Host": "evil.example"}
        )
        self.assertEqual(status, 403)
        self.assertEqual(self.json_body(body)["error"]["code"], "invalid_host")

        # Cross-site browser requests are rejected.
        status, _, body = self.raw(
            "POST",
            "/api/probe",
            good,
            {
                "Content-Type": "application/json",
                "Origin": "http://evil.example",
                "Sec-Fetch-Site": "cross-site",
            },
        )
        self.assertEqual(status, 403)
        self.assertEqual(self.json_body(body)["error"]["code"], "invalid_origin")

        # Same-origin browser requests pass.
        status, _, body = self.raw(
            "POST",
            "/api/probe",
            good,
            {
                "Content-Type": "application/json",
                "Origin": f"http://127.0.0.1:{self.port}",
                "Sec-Fetch-Site": "same-origin",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(self.json_body(body)["topology"], "cluster")

        status, _, body = self.raw("PUT", "/api/probe", b"{}")
        self.assertEqual(status, 405)
        self.assertEqual(self.json_body(body)["error"]["code"], "method_not_allowed")

        status, _, body = self.raw("GET", "/api/jobs/does-not-exist")
        self.assertEqual(status, 404)
        self.assertEqual(self.json_body(body)["error"]["code"], "job_not_found")

        status, _, body = self.raw("GET", "/api/jobs/a/b")
        self.assertEqual(status, 404)
        self.assertEqual(self.json_body(body)["error"]["code"], "not_found")

    def test_preflight_and_full_move_over_http(self):
        request = self.request(
            self.cfg(self.source), self.cfg(self.target, mode="token"), vmid=100, gtype="qemu"
        )
        status, _, body = self.post_json("/api/preflight", request)
        self.assertEqual(status, 200)
        plan = self.json_body(body)
        self.assertTrue(plan["ok"], plan.get("errors"))
        self.assertEqual(plan["effective"]["target_node"], "pve3")
        self.assertEqual(plan["effective"]["target_storage"], "local-lvm")
        self.assertEqual(plan["effective"]["target_bridge"], "vmbr0")
        self.assertEqual(plan["target"]["endpoint"]["host"], "10.0.0.13")
        self.assertEqual(plan["target"]["bridges"], ["vmbr0"])
        self.assertNotIn("can_overwrite", plan)

        status, _, body = self.post_json("/api/jobs", request)
        self.assertEqual(status, 202)
        created = self.json_body(body)
        self.assertEqual(created["status"], "running")
        job_id = created["id"]

        job = None
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            status, _, body = self.raw("GET", f"/api/jobs/{job_id}")
            self.assertEqual(status, 200)
            job = self.json_body(body)
            if job["status"] != "running":
                break
            time.sleep(0.15)
        self.assertIsNotNone(job)
        self.assertEqual(job["status"], "success", job.get("error"))
        self.assertIsNone(job["error"])
        self.assertEqual(job["result"]["target_node"], "pve3")
        self.assertTrue(job["result"]["running"])
        self.assertFalse(job["result"]["source_deleted"])
        self.assertTrue(job["result"]["source_kept"])
        self.assertNotIn("progress", job)
        self.assertEqual(len(job["steps"]), 4)
        self.assertTrue(all(step["state"] in ("done", "skipped") for step in job["steps"]))
        self.assertGreater(len(job["logs"]), 5)
        self.assertIsNotNone(self.target._find_guest(100))
        self.assertEqual(self.target._find_guest(100)["status"], "running")
        self.assertEqual(self.source._find_guest(100)["status"], "stopped")
        self.assertEqual(self.source.remote_migrations[0]["params"]["online"], "1")

        # The token must not leak into the job response or logs.
        serialized = json.dumps(job)
        self.assertNotIn(TOKEN_SECRET, serialized)
        self.assertNotIn("source-pass", serialized)
        self.assertNotIn(TOKEN_ID, serialized)


if __name__ == "__main__":
    unittest.main()
