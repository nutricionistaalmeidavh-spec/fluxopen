"""Blindora private executor on Modal.

deploy:  modal deploy -m executor.modal_app --env <ambiente>
Each audit runs in a single-use container, without access to the Modal workspace or panel secrets.
"""
import json
import os
from pathlib import Path
import shutil
import time
import urllib.error
import urllib.request

import modal

ORIGINS = tuple(x.strip() for x in os.environ.get("BLINDORA_ORIGINS", ",".join((
    "https://blindora-homologacao.nutricionistaalmeidavh.workers.dev",
    "https://fluxopen-security.nutricionistaalmeidavh.workers.dev",
))).split(",") if x.strip())
WORK = Path("/zap/wrk")

def release(name, version, asset, binary, target=None):
    url = f"https://github.com/projectdiscovery/{name}/releases/download/v{version}/{asset}"
    return (f"curl -fsSL {url} -o /tmp/t.zip && unzip -oq /tmp/t.zip {binary} -d /tmp/t && "
            f"install -m 0755 /tmp/t/{binary} /usr/local/bin/{target or binary} && rm -rf /tmp/t /tmp/t.zip")

web_image = (modal.Image.debian_slim(python_version="3.12")
    .pip_install("fastapi[standard]==0.116.1", "cryptography>=43,<47")
    .env({"BLINDORA_ORIGINS": ",".join(ORIGINS)})
    .add_local_python_source("executor", "scanner", "security"))

scan_image = (modal.Image.from_registry("ghcr.io/zaproxy/zaproxy:stable", setup_dockerfile_commands=["USER root"])
    .run_commands(
        "apt-get update && apt-get install -y --no-install-recommends curl unzip git ca-certificates bsdextrautils dnsutils procps && rm -rf /var/lib/apt/lists/*",
        release("nuclei", "3.4.10", "nuclei_3.4.10_linux_amd64.zip", "nuclei"),
        release("subfinder", "2.9.0", "subfinder_2.9.0_linux_amd64.zip", "subfinder"),
        # Renamed: the Python httpx package ships a command with the same name.
        release("httpx", "1.7.1", "httpx_1.7.1_linux_amd64.zip", "httpx", "pd-httpx"),
        release("katana", "1.2.2", "katana_1.2.2_linux_amd64.zip", "katana"),
        "curl -fsSL https://github.com/ffuf/ffuf/releases/download/v2.3.0/ffuf_2.3.0_linux_amd64.tar.gz -o /tmp/f.tgz && "
        "echo 'b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb  /tmp/f.tgz' | sha256sum -c - && "
        "tar -xzf /tmp/f.tgz -C /usr/local/bin ffuf && rm /tmp/f.tgz",
        "curl -fsSL https://github.com/epi052/feroxbuster/releases/download/v2.13.1/x86_64-linux-feroxbuster.tar.gz -o /tmp/x.tgz && "
        "echo '7985c00e6803b0f25d5e9139f7472279f3f4d891429627a5cedc629e53992d80  /tmp/x.tgz' | sha256sum -c - && "
        "tar -xzf /tmp/x.tgz -C /usr/local/bin feroxbuster && chmod +x /usr/local/bin/feroxbuster && rm /tmp/x.tgz",
        "git clone -q --depth 1 --branch v3.2.5 https://github.com/testssl/testssl.sh /opt/testssl && ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh",
        "git clone -q --depth 1 https://github.com/projectdiscovery/nuclei-templates.git /opt/nuclei-templates && rm -rf /opt/nuclei-templates/.git",
        "mkdir -p /zap/wrk && chmod 777 /zap/wrk",
    )
    .run_commands("python3 -m pip install --break-system-packages dnspython==2.8.0 tldextract==5.3.0")
    .env({"IS_CONTAINERIZED": "true"})
    .add_local_dir("scanner", "/root/scanner", ignore=["__pycache__"])
    .add_local_file("security.py", "/root/security.py")
    .add_local_file("executor/manifest.py", "/root/executor/manifest.py")
    .add_local_file("executor/__init__.py", "/root/executor/__init__.py")
    .add_local_file("executor/modal_app.py", "/root/executor/modal_app.py"))

# Reads code only: no web scanner here, and nothing of the repository is installed or run.
code_image = (modal.Image.debian_slim(python_version="3.12")
    .apt_install("git", "curl", "ca-certificates")
    .run_commands(
        "curl -fsSL https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz -o /tmp/gitleaks.tgz",
        "curl -fsSL https://github.com/google/osv-scanner/releases/download/v2.8.1/osv-scanner_linux_amd64 -o /usr/local/bin/osv-scanner",
        "curl -fsSL https://github.com/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_x86 -o /usr/local/bin/opengrep",
        "echo '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb  /tmp/gitleaks.tgz' | sha256sum -c -",
        "echo '57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f  /usr/local/bin/osv-scanner' | sha256sum -c -",
        "echo 'c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74  /usr/local/bin/opengrep' | sha256sum -c -",
        "tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks && rm /tmp/gitleaks.tgz && chmod +x /usr/local/bin/osv-scanner /usr/local/bin/opengrep",
        "gitleaks version && osv-scanner --version && opengrep --version",
    )
    .add_local_dir("scanner", "/root/scanner", ignore=["__pycache__"])
    .add_local_dir("rules", "/root/rules")
    .add_local_file("executor/manifest.py", "/root/executor/manifest.py")
    .add_local_file("executor/__init__.py", "/root/executor/__init__.py")
    .add_local_file("executor/modal_app.py", "/root/executor/modal_app.py"))

app = modal.App("blindora-executor", include_source=False)
seen = modal.Dict.from_name("blindora-executor-seen", create_if_missing=True)

def limit_report(report):
    """Same limits applied by the panel callback."""
    observed = report.get("coverage", {}).get("findings_observed", len(report["findings"]))
    report["findings"] = report["findings"][:80]
    for item in report["modules"]:
        item["excerpt"] = str(item.get("excerpt", ""))[:3500]
    body = json.dumps(report, ensure_ascii=False, separators=(",", ":")).encode()
    if len(body) >= 160000:
        report["findings"] = report["findings"][:30]
    report["coverage"] = {"findings_observed": observed, "findings_transmitted": len(report["findings"]),
                          "truncated": observed > len(report["findings"])}
    return report

def deliver(order, report, attempts=5):
    from executor.manifest import CALLBACK_PATH, NoRedirect
    body = json.dumps(report if order.get("kind") == "repository" else limit_report(report), ensure_ascii=False, separators=(",", ":")).encode()
    opener = urllib.request.build_opener(NoRedirect())
    for attempt in range(attempts):
        try:
            request = urllib.request.Request(order["origin"] + CALLBACK_PATH, data=body, method="POST", headers={
                "Content-Type": "application/json", "Authorization": "Bearer " + order["token"],
                "User-Agent": "Blindora-Executor/1.0"})
            with opener.open(request, timeout=30) as response:
                print("callback", response.status, flush=True)
                return True
        except urllib.error.HTTPError as exc:
            print("callback", exc.code, flush=True)
            if exc.code < 500 and exc.code != 429:
                return False
        except OSError as exc:
            print("callback", type(exc).__name__, flush=True)
        time.sleep(5 * 2 ** attempt)
    return False

@app.function(image=scan_image, cpu=2, memory=4096, timeout=480, max_containers=3, retries=0,
              single_use_containers=True, restrict_modal_access=True)
def run_audit(order):
    from scanner.runner import ROOT, audit
    for item in WORK.iterdir():
        shutil.rmtree(item) if item.is_dir() and not item.is_symlink() else item.unlink()
    shutil.copy(ROOT / "scanner" / "wordlist.txt", WORK / "wordlist.txt")
    env = {k: v for k, v in os.environ.items() if not k.startswith("MODAL_")}
    env["PATH"] = "/usr/local/bin:/zap:" + env.get("PATH", "")
    env["HOME"] = "/root"
    # Two ZAPs run together; by default each one reserves memory according to the whole host.
    settings = Path("/root/.ZAP")
    settings.mkdir(exist_ok=True)
    (settings / ".ZAP_JVM.properties").write_text("-Xmx1g\n")
    try:
        report = audit(order, WORK, native=True, env=env, together=True)
    except Exception as exc:  # The panel must always receive an outcome.
        report = {"id": order["id"], "url": order["url"], "mode": order["mode"], "started": int(time.time()),
                  "ended": int(time.time()), "status": "failed", "modules": [], "findings": [],
                  "error": "Falha no executor: " + type(exc).__name__}
    delivered = deliver(order, report)
    return {"id": order["id"], "status": report["status"], "findings": len(report["findings"]), "delivered": delivered,
            "modules": [{k: m.get(k) for k in ("tool", "status", "seconds")} for m in report["modules"]]}

@app.function(image=code_image, cpu=2, memory=2048, timeout=600, max_containers=2, retries=0,
              single_use_containers=True, restrict_modal_access=True)
def run_repository(order):
    from scanner.repo_audit import audit_repository
    try:
        report = audit_repository(order)
    except Exception as exc:  # The panel must always receive an outcome.
        report = {"id": order["id"], "status": "failed", "commit": "", "modules": [], "findings": [],
                  "error": "Falha no executor: " + type(exc).__name__}
    delivered = deliver(order, report)
    return {"id": order["id"], "status": report["status"], "findings": len(report["findings"]), "delivered": delivered,
            "modules": report["modules"], "error": report["error"]}

@app.function(image=web_image, max_containers=2, timeout=60)
@modal.fastapi_endpoint(method="POST", label="blindora-executor", docs=False)
def submit(body: dict):
    from fastapi import HTTPException
    from executor.manifest import Rejected, verify
    from security import normalize_target
    try:
        order = verify(body, ORIGINS)
        if order.get("kind") != "repository":
            order["url"] = normalize_target(order["url"], resolve=True)
    except (Rejected, ValueError) as exc:
        raise HTTPException(status_code=403, detail=str(exc)[:200])
    if not seen.put(order["id"], int(time.time()), skip_if_exists=True):
        raise HTTPException(status_code=409, detail="Auditoria já recebida")
    call = (run_repository if order.get("kind") == "repository" else run_audit).spawn(order)
    return {"accepted": True, "id": order["id"], "call": call.object_id}
