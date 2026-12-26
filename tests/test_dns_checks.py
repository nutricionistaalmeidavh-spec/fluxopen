import json
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

try:
    import dns.exception
    from scanner import dns_checks as d
except ImportError:
    d = None
from scanner.runner import ZAP_EXCLUDE, command, execute, exploited_templates, normalize_findings, zap_plan


@unittest.skipIf(d is None, "dnspython e tldextract não instalados")
class DnsChecks(unittest.TestCase):
    def zone(self, data, broken=()):
        def resolve(name, kind):
            if name in broken:
                raise dns.exception.Timeout()
            if name not in data:
                raise d.Missing(name)
            return data[name].get(kind, [])
        return resolve

    def rules(self, data, host="www.padaria.com.br"):
        return {f["rule_id"]: f["severity"] for f in d.email(host, self.zone(data))[1]}

    def test_email_policies(self):
        domain = "padaria.com.br"
        self.assertEqual(self.rules({domain: {"MX": ["mx.x.com"]}}), {"spf-ausente": "medium", "dmarc-ausente": "medium"})
        self.assertEqual(self.rules({domain: {}}), {"spf-ausente": "low", "dmarc-ausente": "low"})
        good = {domain: {"MX": ["m"], "TXT": ["v=spf1 -all"]}, "_dmarc." + domain: {"TXT": ["v=DMARC1; p=reject"]}}
        self.assertEqual(self.rules(good), {})
        weak = {domain: {"TXT": ["v=spf1 +all"]}, "_dmarc." + domain: {"TXT": ["v=DMARC1; p=none"]}}
        self.assertEqual(self.rules(weak), {"spf-aberto": "high", "dmarc-observa": "low"})
        twice = {domain: {"TXT": ["v=spf1 -all", "v=spf1 ~all"]}, "_dmarc." + domain: {"TXT": ["v=DMARC1;p=quarantine"]}}
        self.assertEqual(self.rules(twice), {"spf-duplicado": "medium"})

    def test_spf_lookup_limit_and_loop(self):
        data = {"a.com": {"TXT": ["v=spf1 include:b.com -all"]}, "b.com": {"TXT": ["v=spf1 include:a.com include:b.com a mx ip4:1.1.1.1 -all"]}}
        self.assertEqual(d.spf_lookups(data["a.com"]["TXT"][0], self.zone(data), {"a.com"}), 5)

    def test_dns_failure_is_not_absence(self):
        with self.assertRaises(dns.exception.DNSException):
            d.email("padaria.com.br", self.zone({}, broken=("padaria.com.br",)))
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(d, "email", side_effect=dns.exception.Timeout()):
            self.assertEqual(execute("email", "https://a.com/", "a.com", Path(temp))["status"], "error")

    def test_shared_address_is_skipped(self):
        self.assertEqual(d.email("loja.workers.dev", self.zone({}))[0], "skipped")

    def test_lookalikes_ignore_own_and_unregistered(self):
        data = {"padaria.com.br": {"NS": ["ns1"]}, "padaria.com": {"MX": ["m"], "NS": ["ns1"]},
                "padaria.net": {"MX": ["m"], "NS": ["ns9"]}, "padaria.org": {"NS": ["ns9"]}}
        self.assertEqual(d.lookalikes("padaria.com.br", self.zone(data)), (["padaria.net"], 0))

    def test_abandoned_subdomains(self):
        data = {"a.com": {"A": ["1.1.1.1"]}, "velho.a.com": {"CNAME": ["x.azurewebsites.net"]}, "ok.a.com": {"CNAME": ["vivo.com"]},
                "vivo.com": {"A": ["1.1.1.1"]}, "livre.a.com": {"CNAME": ["loja.sumiu.com.br"]}, "interno.a.com": {"CNAME": ["z.a.com"]},
                "outro.a.com": {"CNAME": ["y.servico.com"]}, "servico.com": {"SOA": ["s"]}}
        names = ["velho.a.com", "ok.a.com", "livre.a.com", "interno.a.com", "outro.a.com", "alheio.com"]
        status, found, _ = d.abandoned("a.com", names, self.zone(data))
        self.assertEqual(status, "ok")
        self.assertEqual({f["url"]: f["severity"] for f in found},
                         {"https://velho.a.com/": "high", "https://livre.a.com/": "high", "https://outro.a.com/": "medium"})
        self.assertEqual(d.abandoned("a.com", ["ok.a.com"], self.zone(data, broken=("vivo.com",)))[0], "warning")

    def test_outdated_versions(self):
        cycles = [{"cycle": "8.6", "eol": "2030-12-31"}, {"cycle": "7.4", "eol": "2022-11-28"}, {"cycle": "3", "eol": True}]
        run = lambda *tech: d.outdated([{"tech": list(tech)}], "https://a.com/", lambda product: cycles, date(2026, 12, 26))
        self.assertEqual([f["rule_id"] for f in run("PHP:7.4.3", "jQuery:3.6.0")[1]], ["sem-suporte-php", "sem-suporte-jquery"])
        self.assertEqual(run("PHP:8.6.1", "PHP", "Nginx:desconhecida", "Outro:1.0")[1], [])
        def down(product): raise OSError()
        self.assertEqual(d.outdated([{"tech": ["PHP:7.4"]}], "https://a.com/", down)[0], "error")


class ActiveChecks(unittest.TestCase):
    def test_older_exploited_templates_are_selected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for year, name, tags in (("2021", "a", "cve,kev,rce"), ("2021", "b", "cve,rce"), ("2026", "c", "cve,kev")):
                folder = root / "nuclei-templates/http/cves" / year
                folder.mkdir(parents=True, exist_ok=True)
                (folder / (name + ".yaml")).write_text("info:\n  tags: " + tags + "\n")
            self.assertEqual(exploited_templates(root, "/out"), ["-t", "/out/kev.txt"])
            self.assertEqual((root / "kev.txt").read_text(), "/out/nuclei-templates/http/cves/2021/a.yaml\n")

    def test_zap_active_scope(self):
        plan = zap_plan("https://loja.com.br/a?b=1", Path("/x"))
        spider = next(j for j in plan["jobs"] if j["type"] == "spider")
        self.assertFalse(spider["parameters"]["postForm"])
        context = plan["env"]["contexts"][0]
        import re
        self.assertTrue(re.fullmatch(context["includePaths"][0], "https://loja.com.br/item?id=1"))
        self.assertFalse(re.fullmatch(context["includePaths"][0], "https://loja.com.br.evil.com/"))
        for path in ("/logout", "/pedido/Excluir?id=1"):
            self.assertTrue(re.fullmatch(ZAP_EXCLUDE.replace("(?i)", ""), "https://loja.com.br" + path, re.I))

    def test_conservative_audit_never_submits_forms(self):
        args = command("zap", "https://a.com/", "a.com")
        self.assertIn("--autooff", args)
        self.assertIn("spider.postform=false", args[args.index("-z") + 1])

    def test_only_active_rules_are_reported(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            alerts = [{"pluginid": p, "name": "x", "riskcode": "3", "instances": [{"uri": "https://a.com/i"}]} for p in ("40018", "10038")]
            (root / "zap-ativo.json").write_text(json.dumps({"site": [{"alerts": alerts}]}))
            found = normalize_findings("zap-ativo", root)
            self.assertEqual([(f["tool"], f["rule_id"], f["severity"]) for f in found], [("zap-ativo", "40018", "high")])


if __name__ == "__main__":
    unittest.main()
