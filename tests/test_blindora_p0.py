"""Regressões encontradas na avaliação comercial: nenhum achado pode sumir em silêncio."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from scanner import local_code_runner as runner
from scanner.code_audit import normalize, safe_path
from scanner.runner import command, execute, excerpt, native_args

OSV={"results":[{"source":{"path":"/repo/app/package-lock.json"},"packages":[{"package":{"name":"minimist","version":"0.0.8"},
     "groups":[{"ids":["GHSA-a"],"max_severity":"9.8"}],
     "vulnerabilities":[{"id":"GHSA-a","aliases":["CVE-2021-44906"],"summary":"Prototype Pollution",
        "affected":[{"package":{"name":"minimist"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.2.4"}]}]}]}]}]}]}

class NormalizeTests(unittest.TestCase):
    def test_osv_absolute_path_is_kept_relative_to_root(self):
        item=normalize("osv-scanner",OSV,Path("/repo"))[0]
        self.assertEqual(item["location"],"app/package-lock.json")
        self.assertEqual((item["package"],item["installed"],item["fixed"]),("minimist","0.0.8","0.2.4"))
        self.assertEqual(item["severity"],"critical")
        self.assertIn("CVE-2021-44906",item["title"])
    def test_paths_outside_root_are_still_rejected(self):
        self.assertEqual(normalize("osv-scanner",OSV,Path("/other")),[])
        self.assertIsNone(safe_path("/repo-evil/x",Path("/repo")))
        self.assertIsNone(safe_path("/repo/../etc/passwd",Path("/repo")))
    def test_same_cve_in_two_packages_stays_separate(self):
        data={"Results":[{"Target":"package-lock.json","Vulnerabilities":[
            {"VulnerabilityID":"CVE-1","PkgName":"a","InstalledVersion":"1","FixedVersion":"2","Severity":"HIGH"},
            {"VulnerabilityID":"CVE-1","PkgName":"b","InstalledVersion":"1","Severity":"HIGH"}]}]}
        self.assertEqual([x["package"] for x in normalize("trivy",data)],["a","b"])
    def test_third_party_rule_message_is_not_exported(self):
        make=lambda rule:{"results":[{"check_id":rule,"path":"a.js","start":{"line":7},"extra":{"message":"trecho privado","severity":"ERROR"}}]}
        self.assertNotIn("trecho privado",str(normalize("opengrep",make("x.other"))))
        own=normalize("opengrep",make("srv.rules.blindora-js-eval"))[0]
        self.assertEqual((own["ruleId"],own["line"],own["title"]),("blindora-js-eval",7,"trecho privado"))

class RunnerTests(unittest.TestCase):
    def test_no_manifest_is_skipped_not_error(self):
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(runner.shutil,"which",return_value="/bin/x"), \
             mock.patch.object(runner.subprocess,"run",return_value=mock.Mock(returncode=128)):
            self.assertEqual(runner.execute(Path(temp),["osv-scanner"])["modules"][0]["status"],"skipped")
    def test_own_rules_are_the_default(self):
        self.assertTrue(runner.DEFAULT_RULES.is_file())
    def test_zap_warning_count_and_real_line_breaks(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/"zap.json").write_text("{}")
            done=mock.Mock(returncode=2,stdout="FAIL-NEW: 0\tFAIL-INPROG: 0\tWARN-NEW: 7\tWARN-INPROG: 0\n")
            with mock.patch("scanner.runner.subprocess.run",return_value=done):
                self.assertEqual(execute("zap","https://a.com/","a.com",root)["zap_warnings"],7)
            self.assertIn("zap.json:\n",excerpt(root,"zap",""))
    def test_nuclei_without_templates_is_an_error_not_a_clean_result(self):
        with tempfile.TemporaryDirectory() as temp, mock.patch("scanner.runner.prepare_templates"), \
             mock.patch("scanner.runner.subprocess.run",return_value=mock.Mock(returncode=1,stdout="[FTL] Could not run nuclei: no templates provided for scan")):
            self.assertEqual(execute("nuclei","https://a.com/","a.com",Path(temp))["status"],"error")
        self.assertIn("-t",command("nuclei","https://a.com/","a.com"))
    def test_native_arguments_match_docker_arguments(self):
        for tool in ("zap","nuclei","subfinder","httpx","katana","ffuf","feroxbuster","testssl"):
            native=native_args(tool,"https://a.com/","a.com",Path("/zap/wrk"))
            self.assertFalse(any(str(x).startswith("/out/") for x in native),tool)
            self.assertGreaterEqual(len(native),len(command(tool,"https://a.com/","a.com")))
        for tool in ("sqlmap","nikto"):
            with self.assertRaises(ValueError): native_args(tool,"https://a.com/","a.com",Path("/x"))

if __name__=="__main__": unittest.main()
