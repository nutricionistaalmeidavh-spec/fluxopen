"""Run locally installed code scanners against a repository you own or are authorized to audit.

No installation, source upload, shell execution, or project build is performed.
Scanner databases may require network access; use your own isolated runner.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from scanner.code_audit import normalize

DEFAULT_RULES=Path(__file__).resolve().parent.parent/"rules"/"blindora.yaml"
TOOLS=("opengrep","gitleaks","osv-scanner","trivy")

def commands(tool, output, rules=None):
    report=str(output)
    if tool=="opengrep":
        if rules is None:
            raise ValueError("Opengrep exige um conjunto local de regras autorizado")
        return ["opengrep","scan","--config",str(rules),"--json","--output",report,"."]
    if tool=="gitleaks":
        return ["gitleaks","dir",".","--redact=100","--report-format","json","--report-path",report,"--exit-code","0"]
    if tool=="osv-scanner":
        return ["osv-scanner","scan","source","-r","--format","json","--output",report,"."]
    if tool=="trivy":
        return ["trivy","fs","--scanners","vuln,misconfig,secret","--format","json","--output",report,"--exit-code","0","."]
    raise ValueError("Motor inválido")

def execute(root, selected, rules=None, timeout=600):
    output={"schema":1,"modules":[],"batches":[]}
    findings=[]
    with tempfile.TemporaryDirectory(prefix="fluxopen-code-") as temp:
        for tool in selected:
            path=Path(temp)/(tool+".json")
            try:
                args=commands(tool,path,rules)
                if not shutil.which(args[0]):
                    raise RuntimeError("Motor não instalado; nenhuma instalação automática")
                # Avoid forwarding credentials from the invoking shell.
                env={k:v for k,v in os.environ.items() if k in ("PATH","HOME","USERPROFILE","SYSTEMROOT","WINDIR","TMP","TEMP","TMPDIR","LANG","LC_ALL","XDG_CACHE_HOME")}
                proc=subprocess.run(args,cwd=root,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
                if tool=="osv-scanner" and proc.returncode==128:
                    # OSV-Scanner found no manifest or lockfile: nothing to audit, not a failure.
                    output["modules"].append({"tool":tool,"status":"skipped","findings":0,"reason":"Nenhum arquivo de dependências encontrado"})
                    continue
                if proc.returncode not in ((0,1) if tool=="osv-scanner" else (0,)):
                    raise RuntimeError("Motor retornou erro")
                if not path.is_file() or path.stat().st_size>50*1024*1024:
                    raise RuntimeError("Relatório ausente ou superior a 50 MiB")
                data=json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(data,(list,dict)):
                    raise RuntimeError("Formato de relatório inválido")
                items=normalize(tool,data,root)
                findings.extend(items)
                output["modules"].append({"tool":tool,"status":"completed","findings":len(items)})
            except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as exc:
                # Do not emit scanner stdout/stderr, source, absolute paths or secrets.
                output["modules"].append({"tool":tool,"status":"error","reason":type(exc).__name__})
    output["count"]=len(findings)
    output["batches"]=[{"findings":findings[i:i+100]} for i in range(0,len(findings),100)]
    return output

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository",type=Path)
    parser.add_argument("--authorized",action="store_true",required=True)
    parser.add_argument("--tools",nargs="+",choices=TOOLS,default=list(TOOLS))
    parser.add_argument("--rules",type=Path,default=DEFAULT_RULES,help="Regras Opengrep; padrão: regras próprias da Blindora (MIT)")
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    root=args.repository.resolve()
    if not root.is_dir():parser.error("Diretório inválido")
    rules=args.rules.resolve()
    if "opengrep" in args.tools and not rules.exists():
        parser.error("Informe --rules com regras locais revisadas e compatíveis")
    if args.output.exists():parser.error("Saída já existe")
    result=execute(root,list(dict.fromkeys(args.tools)),rules)
    with args.output.open("x",encoding="utf-8") as file:
        json.dump(result,file,ensure_ascii=False,indent=2)
    return 1 if any(m["status"]=="error" for m in result["modules"]) else 0

if __name__=="__main__":
    raise SystemExit(main())
