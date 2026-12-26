"""Run signed, low-rate scans in isolated Docker containers and normalize evidence."""
import argparse
import json
import os
import re
import shutil
from pathlib import Path
import subprocess
import sys
import time
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from security import verify_manifest, ACTIVE  # noqa: E402

IMAGES = {
    "zap": "ghcr.io/zaproxy/zaproxy:stable",
    "nuclei": "projectdiscovery/nuclei:latest",
    "subfinder": "projectdiscovery/subfinder:latest",
    "httpx": "projectdiscovery/httpx:latest",
    "katana": "projectdiscovery/katana:latest",
    "testssl": "ghcr.io/testssl/testssl.sh:latest",
    "nikto": "ghcr.io/sullo/nikto:latest",
    "ffuf": "fluxopen/misc:local",
    "feroxbuster": "fluxopen/misc:local",
    "sqlmap": "fluxopen/misc:local",
}
TIMEOUTS = {"zap": 360, "nuclei": 300, "subfinder": 120, "httpx": 90,
            "katana": 180, "ffuf": 150, "feroxbuster": 180,
            "sqlmap": 240, "testssl": 360, "nikto": 210, "zap-ativo": 720}
NATIVE_TIMEOUTS = {"nuclei": 900, "testssl": 900}
# Only on the private executor. INTERNAL checks read public records and never contact the audited site.
INTERNAL = ("email", "subdominios", "versoes")
# Without explicit templates Nuclei exits immediately and used to look like a clean result.
NUCLEI_FOLDERS = ("http/exposures", "http/misconfiguration", "http/takeovers", "http/cves/2025", "http/cves/2026")
NUCLEI_REPOSITORY = "https://github.com/projectdiscovery/nuclei-templates.git"
MISC = {"ffuf", "feroxbuster", "sqlmap"}

# ZAP active rules, limited to SQL injection and reflected XSS.
ZAP_ACTIVE_RULES = (40018, 40012)
# Links that change data or end the session are never opened by the active test.
ZAP_EXCLUDE = r"(?i).*(logout|logoff|signout|sair|delete|remove|excluir|apagar|deletar|remover|cancel|unsubscribe).*"

def zap_plan(target, root):
    """Automation plan as JSON (valid YAML). Forms sent by POST are never submitted."""
    site = urlsplit(target)
    base = site.scheme + "://" + site.netloc
    return {"env": {"contexts": [{"name": "site", "urls": [target], "includePaths": [re.escape(base) + r"(/.*)?(\?.*)?"],
                                  "excludePaths": [ZAP_EXCLUDE]}],
                    "parameters": {"failOnError": True, "failOnWarning": False, "progressToStdout": True}},
            "jobs": [
                {"type": "passiveScan-config", "parameters": {"maxAlertsPerRule": 1, "scanOnlyInScope": True, "enableTags": False}},
                {"type": "spider", "parameters": {"context": "site", "maxDuration": 2, "maxDepth": 4, "threadCount": 1,
                                                  "processForm": True, "postForm": False}},
                {"type": "activeScan", "parameters": {"context": "site", "maxRuleDurationInMins": 4, "maxScanDurationInMins": 8,
                                                      "delayInMs": 200, "threadPerHost": 1, "addQueryParam": False},
                 "policyDefinition": {"defaultStrength": "low", "defaultThreshold": "off",
                                      "rules": [{"id": rule, "strength": "low", "threshold": "medium"} for rule in ZAP_ACTIVE_RULES]}},
                {"type": "report", "parameters": {"template": "traditional-json", "reportDir": str(root),
                                                  "reportFile": "zap-ativo.json"}}]}

def command(tool, target, host):
    """Arguments are lists, never shells; scope remains the single input host."""
    if tool == "zap":
        # The conservative audit only observes: no form is submitted by POST and no link that changes data is opened.
        # --autooff: the automation framework ignores spider.postform.
        quiet = ("-config spider.postform=false -config globalexcludeurl.url_list.url(0).regex=" + ZAP_EXCLUDE +
                 " -config globalexcludeurl.url_list.url(0).description=blindora"
                 " -config globalexcludeurl.url_list.url(0).enabled=true")
        return ["zap-baseline.py", "-t", target, "-m", "1", "-I",
                "-J", "zap.json", "-r", "zap.html", "--autooff", "-z", quiet]
    if tool == "nuclei":
        return ["-u", target, "-jsonl", "-o", "/out/nuclei.jsonl", "-rl", "2",
                "-c", "1", "-timeout", "8", "-retries", "0", "-ni", "-dut",
                "-etags", "dos,stress,fuzz,intrusive", "-duc", "-severity", "medium,high,critical"] + [
                    part for folder in NUCLEI_FOLDERS for part in ("-t", "/out/nuclei-templates/" + folder)]
    if tool == "subfinder":
        return ["-d", host, "-silent", "-o", "/out/subfinder.txt"]
    if tool == "httpx":
        return ["-u", target, "-json", "-silent", "-td", "-o", "/out/httpx.jsonl"]
    if tool == "katana":
        return ["-u", target, "-d", "1", "-rl", "2", "-c", "1", "-silent",
                "-jsonl", "-fs", "fqdn", "-o", "/out/katana.jsonl"]
    if tool == "ffuf":
        return ["ffuf", "-u", target.rstrip("/") + "/FUZZ",
                "-w", "/out/wordlist.txt", "-rate", "2", "-t", "1",
                "-timeout", "10", "-maxtime", "120", "-ac", "-of", "json",
                "-o", "/out/ffuf.json", "-s"]
    if tool == "feroxbuster":
        return ["feroxbuster", "-u", target, "-w", "/out/wordlist.txt",
                "--rate-limit", "2", "--threads", "1", "--depth", "1",
                "--no-recursion", "--json", "--output", "/out/feroxbuster.jsonl",
                "--time-limit", "2m", "--quiet"]
    if tool == "sqlmap":
        return ["python", "/opt/sqlmap/sqlmap.py", "-u", target, "--batch",
                "--smart", "--level", "1", "--risk", "1", "--threads", "1",
                "--timeout", "8", "--retries", "0", "--technique", "BE",
                "--output-dir", "/out/sqlmap"]
    if tool == "testssl":
        return ["--fast", "--quiet", "--color", "0", "--jsonfile-pretty",
                "/out/testssl.json", target]
    if tool == "nikto":
        return ["-h", target, "-timeout", "10s", "-maxtime", "2m",
                "-output", "/tmp/nikto.json", "-Format", "json"]
    raise ValueError("Scanner não reconhecido")

def docker_args(tool, root):
    base = ["docker", "run", "--rm", "--init", "--pids-limit", "256",
            "--memory", "1024m", "--cpus", "1", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--network", "bridge"]
    if tool == "zap":
        base += ["-v", str(root) + ":/zap/wrk"]
    elif tool == "nikto":
        base += ["-v", str(root) + ":/tmp"]
    else:
        base += ["-v", str(root) + ":/out"]
    return base + [IMAGES[tool]]

def native_args(tool, target, host, root):
    """Same arguments without Docker, for isolated single-use containers (Modal executor)."""
    if tool == "zap-ativo":
        plan = root / "zap-ativo.yaml"
        plan.write_text(json.dumps(zap_plan(target, root)))
        # Own home folder: the first ZAP may still be closing.
        return ["zap.sh", "-dir", str(root / "zap-home"), "-cmd", "-silent", "-autorun", str(plan)]
    binaries = {"nuclei": "nuclei", "subfinder": "subfinder", "httpx": "pd-httpx",
                "katana": "katana", "testssl": "testssl.sh"}
    prefix = [binaries[tool]] if tool in binaries else []
    if tool in ("sqlmap", "nikto"):
        raise ValueError("Scanner indisponível neste executor")
    args = [item.replace("/out/", str(root) + "/", 1) if item.startswith("/out/") else item
            for item in command(tool, target, host)]
    if tool == "nuclei":
        # Dedicated machine: still gentle on the target, but enough to finish inside the time limit.
        args[args.index("-rl") + 1], args[args.index("-c") + 1] = "10", "5"
    return prefix + args

def prepare_templates(root):
    """Fetch today's public templates once per audit; the copy baked in the image is only a fallback."""
    target = root / "nuclei-templates"
    baked = Path("/opt/nuclei-templates")
    if target.exists():
        return
    try:
        subprocess.run(["git", "clone", "-q", "--depth", "1", NUCLEI_REPOSITORY, str(target)],
                       check=True, timeout=240, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        if not baked.is_dir():
            raise
        shutil.rmtree(target, ignore_errors=True)
        target.symlink_to(baked)

def exploited_templates(root, prefix):
    """Older CVEs known to be exploited in real attacks (CISA KEV tag). Recent years already run in full."""
    base = root / "nuclei-templates"
    chosen = []
    for path in sorted((base / "http" / "cves").glob("*/*.yaml")):
        if "http/cves/" + path.parent.name in NUCLEI_FOLDERS:
            continue
        if re.search(r"(?m)^\s*tags:.*\bkev\b", path.read_text(errors="replace")):
            chosen.append(prefix + "/nuclei-templates/" + path.relative_to(base).as_posix())
    if not chosen:
        return []
    (root / "kev.txt").write_text("\n".join(chosen) + "\n")
    return ["-t", prefix + "/kev.txt"]

def parse_jsonl(path, max_rows=100):
    if not path.exists():
        return []
    result = []
    with path.open(errors="replace") as handle:
        for line in handle:
            if len(result) >= max_rows:
                break
            try:
                result.append(json.loads(line))
            except (ValueError, json.JSONDecodeError):
                pass
    return result

def normalize_inventory(tool, root, host):
    """Inventory only; never treat discovery as a vulnerability or an authorized target."""
    records = []
    host = str(host or "").lower().rstrip(".")
    if not host:
        return records
    def endpoint(value, status=None):
        try:
            u = urlsplit(str(value))
            if u.scheme not in ("http", "https") or u.hostname != host or u.username or u.password:
                return
            if u.port not in (None, 80, 443):
                return
            clean = u._replace(query="", fragment="").geturl()
            if len(clean) > 300:
                return
            record = {"kind": "endpoint", "url": clean}
            if type(status) is int and 100 <= status <= 599:
                record["status"] = status
            if record not in records and len(records) < 20:
                records.append(record)
        except (ValueError, TypeError):
            return
    try:
        if tool == "subfinder":
            with (root / "subfinder.txt").open(errors="replace") as stream:
                for index, line in enumerate(stream):
                    if index >= 1000 or len(records) >= 20:
                        break
                    name = line.strip().lower().rstrip(".")
                    if len(name) <= 253 and name.endswith("." + host) and re.fullmatch(r"[a-z0-9.-]+", name):
                        record = {"kind": "subdomain", "host": name}
                        if record not in records:
                            records.append(record)
        elif tool == "ffuf":
            data = json.loads((root / "ffuf.json").read_text(errors="replace"))
            rows = data.get("results", []) if isinstance(data, dict) else []
            for row in rows[:100] if isinstance(rows, list) else []:
                if isinstance(row, dict):
                    endpoint(row.get("url"), row.get("status"))
        elif tool in ("httpx", "katana", "feroxbuster"):
            for row in parse_jsonl(root / (tool + ".jsonl")):
                if not isinstance(row, dict):
                    continue
                request = row.get("request")
                response = row.get("response")
                request = request if isinstance(request, dict) else {}
                response = response if isinstance(response, dict) else {}
                endpoint(row.get("url") or request.get("endpoint"),
                         row.get("status_code", row.get("status", response.get("status_code"))))
    except (OSError, ValueError, TypeError):
        pass
    return records


def normalize_findings(tool, root):
    """Normalize structured findings and ZAP stdout fallback, never infer exploits."""
    findings = []
    if tool in INTERNAL:
        try:
            return json.loads((root / (tool + ".json")).read_text())[:150]
        except (OSError, ValueError):
            return []
    if tool == "nuclei":
        for item in parse_jsonl(root / "nuclei.jsonl"):
            if not isinstance(item, dict):
                continue
            meta = item.get("info") or {}
            findings.append({"tool": tool, "rule_id": str(item.get("template-id", ""))[:120],
                "severity": str(meta.get("severity", "info")).lower(),
                "title": str(meta.get("name", item.get("template-id", "Nuclei")))[:180],
                "url": str(item.get("matched-at", ""))[:500],
                "description": str(item.get("template-id", ""))[:300]})
    elif tool in ("zap", "zap-ativo"):
        path = root / (tool + ".json")
        if path.exists():
            try:
                data = json.loads(path.read_text(errors="replace"))
                for site in data.get("site", []) if isinstance(data, dict) else []:
                    for alert in site.get("alerts", []):
                        if not isinstance(alert, dict):
                            continue
                        # The second ZAP run also reports passive alerts, already sent by "zap".
                        if tool == "zap-ativo" and str(alert.get("pluginid")) not in map(str, ZAP_ACTIVE_RULES):
                            continue
                        raw_instances = alert.get("instances", [])
                        instances = raw_instances if isinstance(raw_instances, list) else []
                        urls = [str(x.get("uri"))[:500] for x in instances[:12]
                                if isinstance(x, dict) and x.get("uri")]
                        try:
                            count = max(1, min(999, int(alert.get("count", len(instances) or 1))))
                        except (ValueError, TypeError):
                            count = max(1, len(instances))
                        risk = str(alert.get("riskdesc", alert.get("riskcode", "info"))).split(" ")[0].lower()
                        severity = {"0": "info", "1": "low", "2": "medium", "3": "high"}.get(risk, risk)
                        findings.append({"tool": tool,
                            "rule_id": str(alert.get("pluginid", alert.get("alertRef", "")))[:60],
                            "severity": severity, "title": str(alert.get("name", ""))[:180],
                            "url": urls[0] if urls else str(site.get("@name", ""))[:500],
                            "urls": urls, "occurrences": count,
                            "description": str(alert.get("desc", ""))[:500]})
            except (ValueError, OSError):
                pass
        if tool == "zap" and not findings and (root / "zap.log").is_file():
            # ZAP report generation may fail even though baseline warnings are printed.
            # Preserve rule IDs and occurrences; warnings are NOT confirmed exploits.
            log = (root / "zap.log").read_text(errors="replace")[-60000:]
            sections = list(re.finditer(
                r"(?m)^\s*WARN-NEW:\s*(.+?)\s+\[(\d{5})\]\s+x\s+(\d+)\s*$", log))
            for index, match in enumerate(sections[:100]):
                following = log[match.end():sections[index+1].start()
                                if index+1 < len(sections) else len(log)]
                urls = re.findall(r"https?://[^\s()<>]+", following)[:12]
                findings.append({"tool": "zap", "rule_id": match.group(2),
                    "severity": "warning", "title": match.group(1)[:180],
                    "url": urls[0] if urls else "", "urls": urls,
                    "occurrences": min(999, int(match.group(3))),
                    "description": "Aviso do ZAP Baseline; requer validação técnica."})
    elif tool == "testssl" and (root / "testssl.json").exists():
        try:
            data = json.loads((root / "testssl.json").read_text(errors="replace"))
            entries = []
            if isinstance(data, list):
                entries = [(x, "") for x in data]
            elif isinstance(data, dict):
                # --jsonfile-pretty emits a nested scanResult containing section arrays.
                # clientProblem* are scanner/CLI issues, NOT target vulnerabilities.
                for endpoint in data.get("scanResult", []):
                    if not isinstance(endpoint, dict):
                        continue
                    host = str(endpoint.get("targetHost", ""))[:250]
                    for section, records in endpoint.items():
                        if isinstance(records, list) and section != "pretest":
                            entries.extend((x, host) for x in records)
            for item, host in entries:
                if not isinstance(item, dict):
                    continue
                severity = str(item.get("severity", "info")).lower()
                if severity not in ("low", "medium", "high", "critical", "warn", "warning"):
                    continue
                rule_id = str(item.get("id", ""))[:120]
                finding = str(item.get("finding", ""))[:400]
                if not finding or re.search(r"\b(?:not offered|not supported|not vulnerable|disabled)\b",
                                            finding, re.IGNORECASE):
                    continue
                if severity == "warn":
                    severity = "warning"
                findings.append({"tool": "testssl", "rule_id": rule_id,
                    "severity": severity, "title": rule_id,
                    "url": "https://" + host + "/" if host else "",
                    "description": finding})
        except (ValueError, OSError):
            pass
    elif tool == "nikto":
        try:
            data = json.loads((root / "nikto.json").read_text(errors="replace"))
            hosts = data if isinstance(data, list) else [data]
            for entry in hosts[:10]:
                if not isinstance(entry, dict):
                    continue
                rows = entry.get("vulnerabilities", [])
                for row in rows[:100] if isinstance(rows, list) else []:
                    if not isinstance(row, dict) or not isinstance(row.get("msg"), str):
                        continue
                    message = row["msg"].strip()[:180]
                    if not message:
                        continue
                    findings.append({"tool": tool, "rule_id": str(row.get("id", ""))[:120],
                        "severity": "warning", "title": message, "url": "",
                        "description": "Alerta do Nikto; exige revisão técnica."})
        except (OSError, ValueError, TypeError):
            pass
    elif tool == "sqlmap":
        # Only preserve a generic explicit scanner warning; never import payloads or secrets.
        try:
            log = (root / "sqlmap.log").read_text(errors="replace")[-60000:]
            if re.search(r"(?im)^.*sqlmap identified the following injection point", log):
                findings.append({"tool": tool, "rule_id": "sqlmap-reported-injection",
                    "severity": "warning", "title": "Possível injeção SQL relatada pelo scanner",
                    "url": "", "description": "Revisão técnica necessária; evidência sensível omitida."})
        except OSError:
            pass
    return findings[:150]

def excerpt(root, tool, stdout):
    """Preview the tool's actual structured output, not just console chatter."""
    filenames = {
        "zap": "zap.json", "nuclei": "nuclei.jsonl",
        "subfinder": "subfinder.txt", "httpx": "httpx.jsonl",
        "katana": "katana.jsonl", "ffuf": "ffuf.json",
        "feroxbuster": "feroxbuster.jsonl", "testssl": "testssl.json",
        "nikto": "nikto.json", "zap-ativo": "zap-ativo.json",
    }
    filename = filenames.get(tool)
    preview = ""
    if filename:
        path = root / filename
        if path.exists() and path.is_file():
            try:
                with path.open("r", errors="replace") as stream:
                    preview = stream.read(8000)
            except OSError:
                pass
    log = (stdout or "")[-2000:]
    return (("Dados de " + filename + ":\n" + preview + "\n") if preview else "") + log

def internal(tool, target, host, root):
    """Python checks of the private executor; findings go through the same path as the scanners."""
    from scanner import dns_checks
    if tool == "email":
        status, findings, notes = dns_checks.email(host)
    elif tool == "subdominios":
        path = root / "subfinder.txt"
        names = path.read_text(errors="replace").lower().split() if path.exists() else []
        status, findings, notes = dns_checks.abandoned(host, names)
    else:
        path = root / "httpx.jsonl"
        if not path.exists():
            return "skipped", "O site não respondeu ao teste que mostra as versões."
        status, findings, notes = dns_checks.outdated(parse_jsonl(path), target)
    (root / (tool + ".json")).write_text(json.dumps(findings, ensure_ascii=False))
    return status, notes

def execute(tool, target, host, root, native=False, env=None):
    began = time.time()
    if tool in INTERNAL:
        try:
            status, notes = internal(tool, target, host, root)
        except Exception as exc:  # A failed lookup must never look like a clean result.
            status, notes = "error", "Consulta não concluída: " + type(exc).__name__
        return dict(tool=tool, status=status, seconds=round(time.time() - began, 1), excerpt=notes[:8000])
    if tool == "testssl" and urlsplit(target).scheme != "https":
        return dict(tool=tool, status="skipped", seconds=0, excerpt="TLS não se aplica a uma URL HTTP.")
    if tool == "sqlmap" and not urlsplit(target).query:
        return dict(tool=tool, status="skipped", seconds=0,
                    excerpt="Sem parâmetro de query na URL. SQLmap não tentará descobrir formulários ou outras URLs.")
    try:
        if tool == "nuclei":
            prepare_templates(root)
        command_line = (native_args(tool, target, host, root) if native
                        else docker_args(tool, root) + command(tool, target, host))
        if tool == "nuclei":
            command_line += exploited_templates(root, str(root) if native else "/out")
        result = subprocess.run(command_line, cwd=root if native else ROOT, env=env, text=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=NATIVE_TIMEOUTS.get(tool, TIMEOUTS[tool]) if native else TIMEOUTS[tool], check=False, errors="replace")
        log = result.stdout[-60000:]
        (root / (tool + ".log")).write_text(log)
        status = "ok" if result.returncode == 0 else "warning"
        if result.returncode in (125, 126, 127):
            status = "error"
        if tool == "nuclei" and re.search(r"no templates provided|Could not run nuclei", log, re.I):
            status = "error"
        # Some scanner wrappers return 0 after printing CLI usage instead of running.
        if tool == "nikto" and re.search(r"(?im)^\s*(?:Usage:|Options:|Invalid option|Unknown option)", log):
            status = "error"
        if tool == "zap-ativo" and not (root / "zap-ativo.json").exists():
            status = "error"
        # ZAP stdout can contain findings even when structured report generation fails.
        if tool == "zap" and re.search(r"Automation plan failures|NoSuchFileException|failed to generate report", log, re.I):
            status = "warning"
        metrics = {}
        if tool == "zap":
            count = re.search(r"(?<!\w)WARN-NEW:\s*(\d+)(?=\s|$)", log)
            if count:
                metrics["zap_warnings"] = int(count.group(1))
        return dict(tool=tool, status=status, code=result.returncode,
                    seconds=round(time.time() - began, 1),
                    excerpt=excerpt(root, tool, log), **metrics)
    except subprocess.TimeoutExpired:
        return dict(tool=tool, status="error", seconds=round(time.time() - began, 1),
                    partial=True, excerpt="Tempo limite atingido; execução interrompida. Resultados parciais preservados.")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return dict(tool=tool, status="error", seconds=round(time.time() - began, 1),
                    excerpt="Falha ao iniciar: " + str(exc)[:400])

def report_status(modules):
    """No skipped-only run is a fully completed security assessment."""
    states = [m.get("status") for m in modules]
    executed = any(s in ("ok", "warning") for s in states)
    if not executed and any(s == "error" for s in states):
        return "failed"
    if not executed or any(s == "error" for s in states):
        return "completed_with_errors"
    return "completed"


def audit(manifest, output, native=False, env=None, resolve=True):
    """Run every selected tool once and return the normalized report."""
    from security import normalize_target
    report = {"id": manifest["id"], "url": manifest["url"], "mode": manifest["mode"],
              "started": int(time.time()), "ended": None, "status": "running",
              "modules": [], "findings": []}
    host = urlsplit(manifest["url"]).hostname
    try:
        for tool in manifest["tools"]:
            # Repeat DNS check to limit stale resolver data before every tool.
            try:
                if resolve:
                    normalize_target(manifest["url"], resolve=True)
                result = execute(tool, manifest["url"], host, output, native=native, env=env)
            except ValueError as exc:
                result = dict(tool=tool, status="error", seconds=0, excerpt=str(exc))
            if result.pop("partial", False) or result["status"] in ("ok", "warning"):
                report["findings"].extend(normalize_findings(tool, output))
                inventory = normalize_inventory(tool, output, host)
                if inventory:
                    result["inventory"] = inventory
            report["modules"].append(result)
            print(tool + ": " + result["status"], flush=True)
            (output / "progress.json").write_text(json.dumps(report, ensure_ascii=False))
    finally:
        report["ended"] = int(time.time())
        report["status"] = report_status(report["modules"])
        observed = len(report["findings"])
        report["findings"] = report["findings"][:200]
        report["coverage"] = {"findings_observed": observed, "findings_transmitted": len(report["findings"]), "truncated": observed > len(report["findings"])}
        (output / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2))
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--payload", required=True)
    parser.add_argument("--signature", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--expected-id", default="")
    args = parser.parse_args()
    secret = os.environ.get("SCAN_SIGNING_SECRET", "")
    manifest = verify_manifest(args.payload, args.signature, secret, resolve=True)
    if args.expected_id and args.expected_id != manifest["id"]:
        raise ValueError("scan_id não corresponde ao manifesto assinado")
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    output.chmod(0o777)  # Official images run under different non-root UIDs.
    (output / "wordlist.txt").write_text((ROOT / "scanner" / "wordlist.txt").read_text())
    if any(tool in MISC for tool in manifest["tools"]):
        built = subprocess.run(["docker", "build", "-t", "fluxopen/misc:local",
                                "-f", "scanner/Dockerfile.misc", "."],
                               cwd=ROOT, capture_output=True, text=True, timeout=600)
        if built.returncode:
            print("Erro ao construir imagem auxiliar:", built.stderr[-2000:], flush=True)
    report = audit(manifest, output)
    return 0 if report["status"] != "failed" else 1

if __name__ == "__main__":
    sys.exit(main())
