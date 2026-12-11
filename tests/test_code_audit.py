import unittest
from scanner.code_audit import normalize

class CodeAuditTests(unittest.TestCase):
    def test_gitleaks_never_exports_secret(self):
        rows=normalize("gitleaks",[{"RuleID":"generic-api-key","File":"src/config.js","StartLine":3,"Secret":"never-return-this","Match":"never-return-this"}])
        self.assertEqual(len(rows),1)
        self.assertNotIn("never-return-this",str(rows))
        self.assertEqual(rows[0]["location"],"src/config.js")
    def test_opengrep_discards_snippets_and_absolute_paths(self):
        rows=normalize("opengrep",{"results":[{"check_id":"rule","path":"src/app.py","extra":{"severity":"ERROR","lines":"private code"}},{"check_id":"rule","path":"/etc/passwd","extra":{}}]})
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["severity"],"high")
        self.assertNotIn("private code",str(rows))
    def test_osv_and_trivy_dependency_records(self):
        osv={"results":[{"source":{"path":"package-lock.json"},"packages":[{"package":{"name":"example"},"vulnerabilities":[{"id":"OSV-test"}]}]}]}
        self.assertEqual(normalize("osv-scanner",osv)[0]["ruleId"],"OSV-test")
        trivy={"Results":[{"Target":"Dockerfile","Misconfigurations":[{"ID":"TEST","Severity":"MEDIUM"}],"Vulnerabilities":[{"VulnerabilityID":"CVE-test","Severity":"HIGH"}]}]}
        self.assertEqual(len(normalize("trivy",trivy)),2)
