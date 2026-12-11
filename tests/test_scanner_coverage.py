import json
import tempfile
import unittest
from pathlib import Path

from scanner.runner import normalize_findings, normalize_inventory


class ScannerCoverageTests(unittest.TestCase):
    def test_discovery_is_inventory_not_vulnerability_and_strips_query(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "httpx.jsonl").write_text(json.dumps({
                "url": "https://example.org/app?token=private", "status_code": 200
            }) + "\n")
            self.assertEqual(normalize_findings("httpx", root), [])
            items = normalize_inventory("httpx", root, "example.org")
            self.assertEqual(items, [{"kind": "endpoint", "url": "https://example.org/app", "status": 200}])

    def test_discovery_does_not_expand_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "subfinder.txt").write_text("api.example.org\nnotexample.org\napi.example.org\n")
            self.assertEqual(normalize_inventory("subfinder", root, "example.org"),
                             [{"kind": "subdomain", "host": "api.example.org"}])

    def test_nikto_alert_is_unconfirmed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nikto.json").write_text(json.dumps({"host": "example.org",
                "vulnerabilities": [{"id": "123", "msg": "Review configuration", "url": "/app"}]}))
            rows = normalize_findings("nikto", root)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["severity"], "warning")
            self.assertEqual(rows[0]["rule_id"], "123")

    def test_malformed_inventory_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ffuf.json").write_text("{broken")
            self.assertEqual(normalize_inventory("ffuf", root, "example.org"), [])
