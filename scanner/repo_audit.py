"""Analysis of one repository that the customer connected on GitHub, in a single-use container.

The code is only read: nothing is installed, built or executed. The access lasts for the clone alone, and the report
carries rule, file, line and package names, never source or the value of a secret.
"""
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import urllib.request

from scanner.code_audit import RANK, normalize
from scanner.local_code_runner import DEFAULT_RULES, execute

CODE_TOOLS = ("gitleaks", "osv-scanner", "opengrep")
MAX_FINDINGS = 120
# Commits of the main branch: enough for old secrets without downloading the whole life of a large project.
HISTORY = 1000


class CloneFailed(Exception):
    pass


def clone(repository, token, target, base="https://github.com/", timeout=100):
    """The token goes in the environment of git alone: never in arguments, files or the saved remote."""
    header = "AUTHORIZATION: basic " + base64.b64encode(("x-access-token:" + token).encode()).decode()
    env = {"PATH": os.environ.get("PATH", ""), "HOME": tempfile.gettempdir(), "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_COUNT": "3",
           "GIT_CONFIG_KEY_0": "http.extraHeader", "GIT_CONFIG_VALUE_0": header,
           "GIT_CONFIG_KEY_1": "http.followRedirects", "GIT_CONFIG_VALUE_1": "false",
           # A link in the repository could point to a file of the container.
           "GIT_CONFIG_KEY_2": "core.symlinks", "GIT_CONFIG_VALUE_2": "false"}
    last = None
    for depth in (HISTORY, 1):
        shutil.rmtree(target, ignore_errors=True)
        try:
            done = subprocess.run(["git", "clone", "--quiet", "--single-branch", "--no-tags", "--depth", str(depth), "--",
                                   base + repository + ".git", str(target)], env=env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            last = "tempo"
            continue
        if done.returncode == 0:
            # Keeps core.symlinks for later reads of this copy.
            return depth
        last = "recusado"
        break
    raise CloneFailed(last)


def revoke(token):
    """GitHub keeps the access for one hour; it is given back as soon as the copy ends."""
    request = urllib.request.Request("https://api.github.com/installation/token", method="DELETE", headers={
        "Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "User-Agent": "Blindora"})
    try:
        urllib.request.urlopen(request, timeout=10).close()
    except OSError:
        pass


def history(root, current, timeout=90):
    """Secrets in every commit. The ones that left the current version stay readable in the old ones."""
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "gitleaks.json"
        env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG")}
        done = subprocess.run(["gitleaks", "git", ".", "--redact=100", "--no-banner", "--report-format", "json", "--report-path", str(path),
                               "--exit-code", "0"], cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=timeout, check=False)
        if done.returncode or not path.is_file():
            raise RuntimeError("gitleaks")
        found = normalize("gitleaks", json.loads(path.read_text(encoding="utf-8")), root)
    now = {(item["ruleId"], item["location"]) for item in current}
    old = [item for item in found if (item["ruleId"], item["location"]) not in now]
    for item in old:
        item["title"] = "Possível credencial no histórico: saiu da versão atual, mas continua nos envios antigos"
        item.pop("line", None)
    return old


def commit_of(root):
    done = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, timeout=20, check=False)
    return done.stdout.strip() if done.returncode == 0 else ""


def audit_repository(order, base="https://github.com/", rules=DEFAULT_RULES, give_back=revoke):
    report = {"id": order["id"], "status": "failed", "commit": "", "modules": [], "findings": [], "error": ""}
    with tempfile.TemporaryDirectory(prefix="repo-") as temp:
        root = Path(temp) / "codigo"
        access = order.pop("access")
        try:
            depth = clone(order["repository"], access, root, base)
        except CloneFailed as exc:
            report["error"] = ("O repositório é grande demais para baixar no tempo da análise" if str(exc) == "tempo"
                               else "O GitHub não liberou o repositório. Confira se ele ainda existe e se a Blindora tem acesso")
            return report
        finally:
            give_back(access)
        report["commit"] = commit_of(root)
        if not report["commit"]:
            report["error"] = "O repositório está vazio"
            return report
        done = execute(root, CODE_TOOLS, rules, timeout=90)
        report["modules"] = [{"tool": m["tool"], "status": m["status"], "findings": m.get("findings", 0)} for m in done["modules"]]
        findings = [f for b in done["batches"] for f in b["findings"]]
        secrets, whole = report["modules"][0], depth > 1
        if whole and secrets["status"] == "completed":
            try:
                old = history(root, [f for f in findings if f["tool"] == "gitleaks"])
                findings += old
                secrets["findings"] += len(old)
            except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
                whole = False
        if not whole and secrets["status"] == "completed":
            secrets["status"] = "partial"
    findings.sort(key=lambda f: (-RANK[f["severity"]], f["tool"], f["location"]))
    report["observed"], report["findings"] = len(findings), findings[:MAX_FINDINGS]
    if report["observed"] > MAX_FINDINGS:
        # What was left out must not look fixed.
        kept = [f["tool"] for f in report["findings"]]
        for module in report["modules"]:
            if kept.count(module["tool"]) < module["findings"]:
                module["status"] = "partial"
    failed = [m for m in report["modules"] if m["status"] == "error"]
    if len(failed) == len(report["modules"]):
        report["error"] = "As ferramentas não conseguiram ler este repositório"
    else:
        report["status"] = "completed_with_errors" if failed or not whole else "completed"
        if not whole:
            report["error"] = "Só a versão atual do código foi analisada: o histórico não coube no tempo"
    return report
