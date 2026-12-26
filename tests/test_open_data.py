"""Secret keys in the site code and data open without login, against simulated Supabase, Firebase and Worker."""
import base64
import json
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from scanner import open_data as o

SITE = "https://loja.example.com/"
REF = "abcdefghijklmnopqrst"


def jwt(role):
    body = base64.urlsafe_b64encode(json.dumps({"iss": "supabase", "ref": REF, "role": role}).encode()).decode().rstrip("=")
    return "eyJhbGciOiJIUzI1NiJ9." + body + ".c2lnbmF0dXJlLXNpZ25hdHVyZS0x"


# Built at run time so that secret scanners do not flag the repository.
STRIPE = "sk_" + "live_" + "51HqZr8KbVn3TyWm6PdXs2Lg"
FIREBASE = "AIza" + "SyB4kT9wQz7LmN2pRc5VxE8uHj3Gd6Fa1Yo"[:35]
APP = ('const s=createClient("https://' + REF + '.supabase.co","' + jwt("anon") + '");'
       's.from("clientes").select();s.from("produtos").select();s.from("vazia").select();s.storage.from("contratos").list();'
       'const f={apiKey:"' + FIREBASE + '",projectId:"loja-app",storageBucket:"loja-app.appspot.com",databaseURL:"https://loja-app.firebaseio.com"};'
       'collection(db,"pedidos");collection(db,"fechada");'
       'fetch("/api/usuarios");fetch("/api/produtos");fetch("/api/privada");fetch("/api/logout");'
       'fetch("/api/pedidos",{method:"POST"});fetch("/api/clientes/"+id);')


class World:
    """Answers like the real services and records every request."""

    def __init__(self, app=APP):
        self.app, self.calls = app, []

    def __call__(self, method, url, headers=None, body=None, limit=0, timeout=0):
        self.calls.append((method, url, body))
        u = urlsplit(url)
        js = {"Content-Type": "application/json; charset=utf-8"}
        if u.hostname == "loja.example.com":
            pages = {"/": (200, {"Content-Type": "text/html"}, b'<html><script src="/assets/app.js"></script>'
                           b'<script src="https://cdn.other.com/x.js"></script>'),
                     "/assets/app.js": (200, {}, self.app.encode()),
                     "/api/usuarios": (200, js, json.dumps({"data": [
                         {"nome": "Ana", "email": "ana.segredo@example.com", "senhaHash": "x", "cpf": "11122233344"},
                         {"nome": "Bia", "email": "bia.segredo@example.com", "cpf": "55566677788"}]}).encode()),
                     "/api/produtos": (200, js, b'[{"nome":"Caneta","preco":3},{"nome":"Lapis","preco":2}]'),
                     "/api/privada": (401, js, b"")}
            return pages.get(u.path, (200, {"Content-Type": "text/html"}, b"<html>inicio</html>"))
        if u.hostname == REF + ".supabase.co":
            if "/storage/" in u.path:
                return 200, js, b'[{"name":"contrato-ana.pdf"}]'
            size = {"clientes": "0-0/1240", "produtos": "0-0/38", "vazia": "*/0"}[u.path.rsplit("/", 1)[1]]
            return 206, {"Content-Range": size}, b""
        if u.hostname == "firestore.googleapis.com":
            if b'"pedidos"' in body:
                return 200, js, b'[{"result":{"aggregateFields":{"n":{"integerValue":"12"}}}}]'
            return 403, js, b""
        if u.hostname == "loja-app.firebaseio.com":
            return 401, js, b""
        if u.hostname == "firebasestorage.googleapis.com":
            return 403, js, b""
        raise AssertionError("unexpected host " + url)


class OpenDataTest(unittest.TestCase):
    def run_all(self, owned, app=APP):
        world = World(app)
        with tempfile.TemporaryDirectory() as folder:
            first = o.check_secrets(SITE, Path(folder), world)
            second = o.check_open_data(SITE, Path(folder), owned, world)
        return world, first, second

    def test_public_keys_are_not_secrets(self):
        _, (status, found, _), _ = self.run_all(False)
        self.assertEqual((status, found), ("ok", []))

    def test_secret_keys_are_found_without_their_value(self):
        _, (_, found, notes), _ = self.run_all(False, APP + jwt("service_role") + '";k="' + STRIPE + '"')
        self.assertEqual({x["rule_id"] for x in found}, {"chave-supabase", "chave-stripe"})
        self.assertNotIn(STRIPE, json.dumps(found) + notes)
        self.assertNotIn(jwt("service_role"), json.dumps(found) + notes)

    def test_placeholders_are_ignored(self):
        self.assertEqual(o.secrets({"a.js": '"sk_' + "live_" + "x" * 30 + '"'}), [])

    def test_open_data_is_reported_by_name_and_amount(self):
        _, _, (status, found, notes) = self.run_all(True)
        rules = {x["rule_id"]: x for x in found}
        self.assertEqual(status, "ok")
        self.assertEqual(set(rules), {"rota-/api/usuarios", "supabase-tabela-clientes", "supabase-tabela-produtos",
                                      "supabase-arquivos-contratos", "firebase-colecao-pedidos"})
        self.assertIn("1.240 registros", rules["supabase-tabela-clientes"]["title"])
        self.assertEqual(rules["supabase-tabela-clientes"]["severity"], "high")
        self.assertEqual(rules["supabase-tabela-produtos"]["severity"], "medium")
        for value in ("ana.segredo", "11122233344", "contrato-ana", "Caneta"):
            self.assertNotIn(value, json.dumps(found) + notes)

    def test_never_writes_and_skips_actions_and_other_companies(self):
        world, _, _ = self.run_all(True)
        urls = [x[1] for x in world.calls]
        for part in ("logout", "cdn.other.com", "/api/pedidos", "/api/clientes"):
            self.assertFalse([x for x in urls if part in x], part)
        for method, url, _ in world.calls:
            self.assertIn(method, ("GET", "HEAD", "POST"))
            if method == "POST":  # Only the two read operations that these services expose as POST.
                self.assertRegex(url, r":runAggregationQuery|/storage/v1/object/list/")
        self.assertTrue(all(x[0] == "HEAD" for x in world.calls if "/rest/v1/" in x[1]))

    def test_database_needs_the_owner_confirmation(self):
        world, _, (status, found, notes) = self.run_all(False)
        self.assertEqual(status, "warning")
        self.assertIn("pulado", notes)
        self.assertEqual([x["rule_id"] for x in found], ["rota-/api/usuarios"])
        self.assertEqual({urlsplit(x[1]).hostname for x in world.calls}, {"loja.example.com"})

    def test_environment_file(self):
        world = World()
        original = world.__call__

        def fetch(method, url, *rest):
            return (200, {}, b"DB_PASSWORD=abc123\n") if url.endswith("/.env") else original(method, url, *rest)
        with tempfile.TemporaryDirectory() as folder:
            _, found, _ = o.check_open_data(SITE, Path(folder), False, fetch)
        self.assertIn(("arquivo.env", "critical"), [(x["rule_id"], x["severity"]) for x in found])
        self.assertNotIn("abc123", json.dumps(found))

    def test_everything_down_is_an_error_not_a_clean_result(self):
        def fetch(method, url, *rest):
            if urlsplit(url).path in ("/", "/assets/app.js"):
                return World()(method, url, *rest)
            raise OSError("down")
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(o.check_open_data(SITE, Path(folder), True, fetch)[0], "error")

    def test_cut_answer_still_counts(self):
        body = ('{"data": ' + json.dumps([{"email": f"p{i}@example.com"} for i in range(50)]))[:500].encode()
        self.assertGreater(len(o.parse(body, 500)), 5)


if __name__ == "__main__":
    unittest.main()
