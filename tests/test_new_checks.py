"""WordPress, open ports and logged-in checks, against simulated services."""
import base64
import json
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from urllib.parse import urlsplit

from scanner import logged, open_data, ports, wordpress
from scanner.runner import plugin_templates

SITE = "https://loja.example.com/"
JS = {"Content-Type": "application/json"}
page = lambda html: (200, {"Content-Type": "text/html"}, html.encode())
answer = lambda data, status=200: (status, JS, json.dumps(data).encode())


class WordPress(unittest.TestCase):
    HTML = ('<meta name="generator" content="WordPress 6.0.1"><link href="/wp-includes/a.css">' +
            "".join(f'<script src="/wp-content/plugins/{x}/a.js"></script>' for x in ("velho", "novo", "retirado", "pago", "parado")))

    def fetch(self, method, url, *_):
        self.assertEqual(method, "GET")
        u = urlsplit(url)
        if u.hostname == "api.wordpress.org":
            if "stable-check" in url:
                return answer({"6.0.1": "insecure", "6.8": "latest"})
            slug = url.split("%5Bslug%5D=")[1].split("&")[0]
            return {"velho": answer({"version": "3.2", "last_updated": "2026-11-01"}), "novo": answer({"version": "2.0", "last_updated": "2026-11-01"}),
                    "retirado": answer({"error": "closed", "closed": True, "reason": "security-issue"}, 404),
                    "pago": answer({"error": "Plugin not found."}, 404), "parado": answer({"version": "1.0", "last_updated": "2019-01-01"})}[slug]
        tags = {"velho": "3.1.9", "novo": "2.0", "parado": "1.0"}
        for slug, tag in tags.items():
            if u.path == f"/wp-content/plugins/{slug}/readme.txt":
                return 200, {}, f"=== X ===\nStable tag: {tag}\n".encode()
        if u.path == "/wp-json/wp/v2/users":
            return answer([{"slug": "maria-admin"}])
        if u.path == "/wp-content/debug.log":
            return 200, {}, b"[01-Dec-2026 10:00:00 UTC] PHP Warning: segredo-do-log"
        return page(self.HTML) if u.path in ("", "/") else (404, {}, b"")

    def test_versions_plugins_and_public_records(self):
        with tempfile.TemporaryDirectory() as folder:
            status, found, notes = wordpress.check(SITE, Path(folder), self.fetch)
            self.assertIn("velho", (Path(folder) / "wordpress-plugins.txt").read_text())
        self.assertEqual(status, "ok")
        self.assertEqual({x["rule_id"]: x["severity"] for x in found}, {
            "wordpress-inseguro": "high", "plugin-antigo-velho": "medium", "plugin-removido-retirado": "high",
            "plugin-parado-parado": "low", "usuarios-publicos": "low", "registro-de-erros": "high"})
        for value in ("maria-admin", "segredo-do-log"):
            self.assertNotIn(value, json.dumps(found) + notes)

    def test_other_sites_are_left_alone(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(wordpress.check(SITE, Path(folder), lambda *_: page("<p>oi</p>"))[:2], ("ok", []))

    def test_nuclei_receives_only_templates_of_the_plugins_found(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            base = root / "nuclei-templates/http/cves/2019"
            base.mkdir(parents=True)
            (base / "a.yaml").write_text("path: {{BaseURL}}/wp-content/plugins/velho/readme.txt")
            (base / "b.yaml").write_text("path: {{BaseURL}}/wp-content/plugins/outro/readme.txt")
            self.assertEqual(plugin_templates(root), [])
            (root / "wordpress-plugins.txt").write_text("velho")
            self.assertEqual(plugin_templates(root), ["-t", str(base / "a.yaml")])


class Ports(unittest.TestCase):
    def run_it(self, own=True, addresses=("93.184.216.34",), names=("servidor.example.net",), opened=(3306, 22), panel=False):
        self.dialed = []

        def dial(address, port):
            self.dialed.append(port)
            return b"" if port in opened else None

        def fetch(method, url, *_):
            return page("<title>phpMyAdmin</title>") if panel and "phpmyadmin" in url else (404, {}, b"")
        return ports.check(SITE, own, fetch, lambda host: (list(addresses), list(names)), dial)

    def test_open_database(self):
        _, found, _ = self.run_it()
        self.assertEqual([x["rule_id"] for x in found], ["porta-3306"])
        self.assertNotIn(22, self.dialed)

    def test_never_connects_without_confirmation_or_to_shared_places(self):
        for options in (dict(own=False), dict(addresses=("104.16.1.1",)), dict(names=("srv1.main-hosting.eu",)), dict(names=("d1.cloudfront.net",))):
            status, found, notes = self.run_it(**options)
            self.assertEqual((found, self.dialed), ([], []), options)
            self.assertIn("Não testadas", notes)

    def test_private_address_is_refused(self):
        status, found, _ = self.run_it(addresses=("10.0.0.5",), panel=True)
        self.assertEqual((status, [x["rule_id"] for x in found]), ("warning", ["painel-phpmyadmin"]))
        self.assertEqual(self.dialed, [])

    def test_firewall_that_answers_everything_is_not_a_finding(self):
        status, found, _ = self.run_it(opened=tuple(ports.PORTS) + ports.CANARIES)
        self.assertEqual((status, found), ("warning", []))

    def test_panel(self):
        self.assertEqual([x["rule_id"] for x in self.run_it(own=False, panel=True)[1]], ["painel-phpmyadmin"])


ONE, TWO = {"email": "um@example.com", "password": "senha-um-1"}, {"email": "dois@example.com", "password": "senha-dois-2"}


class Logged(unittest.TestCase):
    APP = ('fetch("/api/login",{method:"POST"});fetch("/api/pedidos");fetch("/api/pedidos/"+id);fetch("/api/clientes");'
           'fetch(`/api/faturas/${id}`);fetch("/api/faturas");fetch("/api/categorias");fetch("/api/logout")')
    DATA = {"um@example.com": {"/api/pedidos": ["11", "12"], "/api/clientes": ["1", "2"], "/api/faturas": ["f1"]},
            "dois@example.com": {"/api/pedidos": ["21"], "/api/clientes": ["1", "2"], "/api/faturas": ["f2"]}}

    def site(self, cookie=False, accept=True):
        self.calls = []

        def fetch(method, url, headers=None, body=None, *_):
            headers, path = headers or {}, urlsplit(url).path
            self.calls.append((method, path))
            if path == "/":
                return page('<script src="/app.js"></script>')
            if path == "/app.js":
                return 200, {}, self.APP.encode()
            if path == "/api/login":
                data = json.loads(body)
                if not accept or data["password"] not in (ONE["password"], TWO["password"]):
                    return answer({"error": "x"}, 401)
                if cookie:
                    reply = Message()
                    reply["Set-Cookie"] = "sid=" + data["email"] + "; HttpOnly"
                    return 200, reply, b"{}"
                return answer({"data": {"token": "token-comprido-" + data["email"]}})
            who = next((x for x in self.DATA if x in headers.get("Authorization", "") + headers.get("Cookie", "")), None)
            if path == "/api/categorias":
                return answer([{"id": 1, "nome": "Geral"}])
            if not who:
                return answer({}, 401)
            if path in self.DATA[who]:
                return answer({"itens": [{"id": x, "email": "cliente.segredo@example.com"} for x in self.DATA[who][path]]})
            base, _, key = path.rpartition("/")
            if base == "/api/pedidos":  # Broken: never checks the owner.
                return answer({"id": key, "email": "cliente.segredo@example.com"})
            return answer({}, 403 if base == "/api/faturas" else 404)
        return fetch

    def run_it(self, **options):
        with tempfile.TemporaryDirectory() as folder:
            return logged.check(SITE, Path(folder), [ONE, TWO], False, self.site(**options))

    def test_finds_shared_list_and_changed_number_with_token_or_cookie(self):
        for cookie in (False, True):
            status, found, notes = self.run_it(cookie=cookie)
            self.assertEqual(status, "ok")
            self.assertEqual({x["rule_id"] for x in found}, {"lista-/api/clientes", "registro-/api/pedidos"})
            for value in ("senha-um-1", "um@example.com", "cliente.segredo", "token-comprido"):
                self.assertNotIn(value, json.dumps(found) + notes)
            self.assertEqual({p for m, p in self.calls if m != "GET"}, {"/api/login"})
            self.assertNotIn("/api/logout", [p for _, p in self.calls])

    def test_wrong_password_is_an_error_and_is_tried_once(self):
        status, found, notes = self.run_it(accept=False)
        self.assertEqual((status, found), ("error", []))
        self.assertNotIn("senha-um-1", notes)
        self.assertEqual(sum(p == "/api/login" for _, p in self.calls), 1)

    def test_supabase_tables(self):
        ref = "abcdefghijklmnopqrst"
        body = base64.urlsafe_b64encode(json.dumps({"ref": ref, "role": "anon"}).encode()).decode().rstrip("=")
        app = f'createClient("https://{ref}.supabase.co","eyJhbGciOiJIUzI1NiJ9.{body}.c2lnbmF0dXJlLXNpZ25hdHVyZS0x");s.from("pedidos");s.from("notas")'

        def fetch(method, url, headers=None, data=None, *_):
            u = urlsplit(url)
            if u.path == "/":
                return page("<script>" + app + "</script>")
            if u.path == "/auth/v1/token":
                return answer({"access_token": "sessao-comprida-" + json.loads(data)["email"]})
            if u.path.startswith("/rest/v1/"):
                self.assertIn("select=id", u.query)
                who = headers.get("Authorization", "")
                if not who:
                    return answer([])
                return answer([{"id": 1}] if u.path.endswith("pedidos") else [{"id": 1 if "um@" in who else 2}])
            return 404, {}, b""
        with tempfile.TemporaryDirectory() as folder:
            _, found, _ = logged.check(SITE, Path(folder), [ONE, TWO], True, fetch)
            self.assertEqual([x["rule_id"] for x in found], ["tabela-pedidos"])
            self.assertEqual(logged.check(SITE, Path(folder), [ONE, TWO], False, fetch)[0], "error")


class Cloud(unittest.TestCase):
    def test_open_storage(self):
        text = '"https://loja-notas.s3.sa-east-1.amazonaws.com/a.png" "https://storage.googleapis.com/fechado/b.png"'

        def fetch(method, url, *_):
            return (200, {}, b"<ListBucketResult><Key>nota-ana.pdf</Key></ListBucketResult>") if "loja-notas" in url else (403, {}, b"")
        found, tested, _ = open_data.test_cloud(text, SITE, fetch)
        self.assertEqual(([x["rule_id"] for x in found], tested), (["nuvem-arquivos-loja-notas"], 2))
        self.assertNotIn("nota-ana", json.dumps(found))


if __name__ == "__main__":
    unittest.main()
