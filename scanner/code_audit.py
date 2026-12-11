"""Normalize local open-source code scanner reports; do not upload source or secret values."""
import argparse
import json
import re
from pathlib import Path

SEVERITY = {"ERROR":"high","WARNING":"medium","INFO":"info","UNKNOWN":"warning",
            "LOW":"low","MEDIUM":"medium","HIGH":"high","CRITICAL":"critical"}

def rows(value):
    return value if isinstance(value, list) else []

def obj(value):
    return value if isinstance(value, dict) else {}

def safe_path(value):
    if not isinstance(value,str) or not value or len(value)>300:
        return None
    if value.startswith("/") or any(x in value for x in ("..", "\\",":","?","#")) or any(ord(c)<32 for c in value):
        return None
    return value

def normalize(tool, data):
    result=[]
    def add(rule,path,severity,title):
        path=safe_path(path)
        if not path or not isinstance(rule,str) or not re.fullmatch(r"[A-Za-z0-9_.:/@-]{1,120}",rule):
            return
        result.append({"tool":tool,"ruleId":rule,"location":path,
                       "severity":SEVERITY.get(str(severity).upper(),"warning"),"title":title})
    if tool=="gitleaks":
        for item in rows(data):
            item=obj(item)
            add(item.get("RuleID"),item.get("File"),"HIGH","Possível credencial exposta; revisar e revogar se necessário")
    elif tool=="opengrep":
        for item in rows(obj(data).get("results")):
            item=obj(item)
            add(item.get("check_id"),item.get("path"),obj(item.get("extra")).get("severity"),"Alerta de análise estática; revisar regra e localização")
    elif tool=="osv-scanner":
        for entry in rows(obj(data).get("results")):
            entry=obj(entry)
            path=obj(entry.get("source")).get("path")
            for package in rows(entry.get("packages")):
                for issue in rows(obj(package).get("vulnerabilities")):
                    add(obj(issue).get("id"),path,"UNKNOWN","Dependência associada a aviso OSV; verificar versões e impacto")
    elif tool=="trivy":
        for entry in rows(obj(data).get("Results")):
            entry=obj(entry)
            for key,rule,title in (("Vulnerabilities","VulnerabilityID","Dependência vulnerável"),("Misconfigurations","ID","Configuração a revisar"),("Secrets","RuleID","Possível credencial exposta")):
                for item in rows(entry.get(key)):
                    item=obj(item)
                    add(item.get(rule),entry.get("Target"),item.get("Severity"),title)
    else:
        raise ValueError("Motor não suportado")
    unique={}
    for item in result:
        unique[(item["tool"],item["ruleId"],item["location"])]=item
    return list(unique.values())

def main():
    parser=argparse.ArgumentParser(description="Converta relatórios locais para o formato FluxOpen. Nenhum upload automático.")
    parser.add_argument("tool",choices=("opengrep","gitleaks","osv-scanner","trivy"))
    parser.add_argument("report",type=Path)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    if args.report.stat().st_size>50*1024*1024:
        parser.error("Relatório excede 50 MiB")
    findings=normalize(args.tool,json.loads(args.report.read_text(encoding="utf-8")))
    # Keep the server contract explicit; never silently drop excess findings.
    payload={"batches":[{"findings":findings[i:i+100]} for i in range(0,len(findings),100)],"count":len(findings)}
    with args.output.open("x",encoding="utf-8") as out:
        json.dump(payload,out,ensure_ascii=False,indent=2)

if __name__=="__main__":
    main()
