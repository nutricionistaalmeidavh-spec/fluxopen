import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from scanner import repo_audit

ACCESS = "ghs_" + "acessoDeTeste" * 3
# Built here so that no key-like text lives in this repository.
FAKE = "AKIA" + "Q3EGR7XK5ZPLW2MT"
OLD = "ghp_" + "a8Kd03LmQz7Rt5Vx1Yb9Nc2Wf4Hj6Gp0SeUi"


def git(root, *args):
    subprocess.run(["git", "-c", "user.email=a@b.c", "-c", "user.name=a", "-c", "commit.gpgsign=false", *args], cwd=root, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class RepositoryAudit(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.repo = self.base / "empresa" / "loja.git"
        self.repo.mkdir(parents=True)
        git(self.repo, "init", "-b", "main")
        (self.repo / "velho.js").write_text(f'const token = "{OLD}";\n')
        git(self.repo, "add", "."); git(self.repo, "commit", "-m", "1")
        (self.repo / "velho.js").unlink()
        (self.repo / "config.js").write_text(f'const aws = "{FAKE}";\nfunction x(q) {{ return eval(q); }}\n')
        (self.repo / "package-lock.json").write_text(json.dumps({"name": "loja", "version": "1.0.0", "lockfileVersion": 3, "packages": {
            "": {"name": "loja", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}}, "node_modules/lodash": {"version": "4.17.15"}}}))
        os.symlink("/etc/passwd", self.repo / "atalho")
        git(self.repo, "add", "."); git(self.repo, "commit", "-m", "2")

    def run_audit(self, name="empresa/loja"):
        self.back = []
        return repo_audit.audit_repository({"id": "a" * 32, "repository": name, "access": ACCESS}, "file://" + str(self.base) + "/", give_back=self.back.append)

    def test_access_never_reaches_arguments_or_the_copy(self):
        real, seen = subprocess.run, []
        def spy(args, **options):
            seen.append(" ".join(map(str, args)))
            return real(args, **options)
        target = self.base / "copia"
        with mock.patch.object(repo_audit.subprocess, "run", spy):
            repo_audit.clone("empresa/loja", ACCESS, target, "file://" + str(self.base) + "/")
        self.assertNotIn(ACCESS, "".join(seen))
        self.assertNotIn("extraHeader", (target / ".git" / "config").read_text())
        self.assertFalse((target / "atalho").is_symlink(), "um atalho não pode apontar para fora da cópia")

    def test_refused_copy_gives_the_access_back(self):
        report = self.run_audit("empresa/nao-existe")
        self.assertEqual((report["status"], self.back), ("failed", [ACCESS]))
        self.assertIn("GitHub não liberou", report["error"])
        self.assertNotIn(str(self.base), json.dumps(report))

    def test_excess_does_not_look_fixed(self):
        many = [{"tool": "opengrep", "ruleId": "r", "location": f"a{i}.js", "severity": "low", "title": "t"} for i in range(150)]
        done = {"modules": [{"tool": "gitleaks", "status": "completed", "findings": 0}, {"tool": "opengrep", "status": "completed", "findings": 150}],
                "batches": [{"findings": many}]}
        with mock.patch.object(repo_audit, "execute", return_value=done), mock.patch.object(repo_audit, "history", return_value=[]):
            report = self.run_audit()
        self.assertEqual((len(report["findings"]), report["observed"], report["modules"][1]["status"]), (120, 150, "partial"))

    @unittest.skipUnless(all(shutil.which(t) for t in repo_audit.CODE_TOOLS), "ferramentas não instaladas")
    def test_real_tools(self):
        report = self.run_audit()
        text = json.dumps(report)
        for hidden in (FAKE, OLD, ACCESS, str(self.base)):
            self.assertNotIn(hidden, text)
        found = {(f["tool"], f["location"]): f for f in report["findings"]}
        self.assertEqual(found["gitleaks", "config.js"]["line"], 1)
        self.assertIn("histórico", found["gitleaks", "velho.js"]["title"])
        self.assertEqual(found["osv-scanner", "package-lock.json"]["package"], "lodash")
        self.assertEqual(found["opengrep", "config.js"]["ruleId"], "blindora-js-eval")
        self.assertEqual((report["status"], len(report["commit"]), self.back), ("completed", 40, [ACCESS]))


if __name__ == "__main__":
    unittest.main()
