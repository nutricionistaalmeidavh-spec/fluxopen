import base64
import json
import unittest
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    Ed25519PrivateKey = None
from executor.manifest import Rejected, verify

ORIGIN = "https://painel.example.com"
enc = lambda raw: base64.urlsafe_b64encode(raw).decode().rstrip("=")

@unittest.skipIf(Ed25519PrivateKey is None, "cryptography não instalado")
class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.asked = []
    def load(self, origin):
        self.asked.append(origin)
        return self.key.public_key().public_bytes_raw()
    def order(self, **changes):
        data = {"id": "a" * 32, "token": "b" * 64, "url": "https://example.com/", "tools": ["zap"], "mode": "passive",
                "origin": ORIGIN, "issued": 1000, "expires": 1600, **changes}
        payload = enc(json.dumps(data).encode())
        return {"payload": payload, "signature": enc(self.key.sign(payload.encode()))}
    def check(self, body, now=1100):
        return verify(body, (ORIGIN,), self.load, now)
    def test_valid_order(self):
        self.assertEqual(self.check(self.order())["tools"], ["zap"])
    def test_repository_order(self):
        good = {"kind": "repository", "repository": "Empresa/loja.site", "access": "ghs_" + "x" * 36}
        self.assertEqual(set(self.check(self.order(**good))), {"kind", "repository", "access", "id", "origin", "token"})
        for bad in ({"repository": "../etc"}, {"repository": "a/b/c"}, {"repository": "a/.."}, {"repository": "-x/y"}, {"repository": "a/b\n"},
                    {"repository": None}, {"access": "curto"}, {"access": "x" * 30 + "\nHost: y"}, {"access": None}):
            with self.assertRaises(Rejected):
                self.check(self.order(**{**good, **bad}))
    def test_unknown_origin_is_rejected_before_network(self):
        with self.assertRaises(Rejected): self.check(self.order(origin="https://evil.example.com"))
        self.assertEqual(self.asked, [])
    def test_tampering_expiry_and_scope(self):
        body = self.order(); other = self.order(url="https://outro.com/")
        cases = [{**body, "payload": other["payload"]}, {**body, "signature": enc(b"x" * 64)}, {**body, "signature": None},
                 self.order(expires=99999), self.order(id="x"), self.order(token=""), self.order(tools=[]),
                 self.order(tools=["sqlmap"], mode="active"), self.order(tools=["nuclei"]), self.order(mode="outro"), {}, {"payload": "%%"}]
        for case in cases:
            with self.assertRaises(Rejected): self.check(case)
        with self.assertRaises(Rejected): self.check(body, now=1601)

if __name__ == "__main__": unittest.main()
