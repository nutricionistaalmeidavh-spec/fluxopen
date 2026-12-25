"""Normalize local open-source code scanner reports; do not upload source or secret values."""
import argparse
import json
import re
from pathlib import Path, PurePosixPath

SEVERITY = {"ERROR":"high","WARNING":"medium","INFO":"info","UNKNOWN":"warning",
            "LOW":"low","MODERATE":"medium","MEDIUM":"medium","HIGH":"high","CRITICAL":"critical"}
RANK = {"warning":0,"info":1,"low":2,"medium":3,"high":4,"critical":5}

def rows(value):
    return value if isinstance(value, list) else []

def obj(value):
    return value if isinstance(value, dict) else {}

def safe_path(value, root=None):
    if not isinstance(value,str) or not value:
        return None
    value=value.replace("\\","/")
    if root and value.startswith("/"):
        # Engines such as OSV-Scanner print absolute paths: keep only the part inside the audited root.
        base=str(root).replace("\\","/").rstrip("/")+"/"
        if not value.startswith(base):
            return None
        value=value[len(base):]
    if value.startswith("./"):
        value=value[2:]
    if not value or len(value)>300 or value.startswith("/") or ".." in value:
        return None
    if any(x in value for x in (":","?","#")) or any(ord(c)<32 for c in value):
        return None
    return value

def safe_text(value, limit):
    """Package names, versions and advisory titles only; never source or matches."""
    if not isinstance(value,(str,int,float)) or isinstance(value,bool):
        return None
    value=re.sub(r"[\x00-\x1f\x7f]+"," ",str(value)).strip()
    return value[:limit] or None

def cvss_severity(score):
    try:
        score=float(score)
    except (TypeError,ValueError):
        return None
    if score<=0:
        return None
    return "critical" if score>=9 else "high" if score>=7 else "medium" if score>=4 else "low"

def osv_fixed(issue, name):
    fixed=[]
    for affected in rows(issue.get("affected")):
        affected=obj(affected)
        if name and obj(affected.get("package")).get("name") not in (None,name):
            continue
        for item in rows(affected.get("ranges")):
            if obj(item).get("type")=="GIT":
                continue
            for event in rows(obj(item).get("events")):
                version=safe_text(obj(event).get("fixed"),60)
                if version and version not in fixed:
                    fixed.append(version)
    return ", ".join(fixed[:4])[:120] or None

def normalize(tool, data, root=None):
    result=[]
    def add(rule,path,severity,title,**extra):
        path=safe_path(path,root)
        if not path or not isinstance(rule,str) or not re.fullmatch(r"[A-Za-z0-9_.:/@-]{1,120}",rule):
            return
        level=severity if severity in RANK else SEVERITY.get(str(severity).upper(),"warning")
        item={"tool":tool,"ruleId":rule,"location":path,"severity":level,"title":title[:180]}
        for key,limit in (("package",120),("installed",60),("fixed",120)):
            value=safe_text(extra.get(key),limit)
            if value:
                item[key]=value
        line=extra.get("line")
        if type(line) is int and 0<line<10_000_000:
            item["line"]=line
        result.append(item)
    if tool=="gitleaks":
        for item in rows(data):
            item=obj(item)
            add(item.get("RuleID"),item.get("File"),"HIGH","Possível credencial exposta; revisar e revogar se necessário",line=item.get("StartLine"))
    elif tool=="opengrep":
        for item in rows(obj(data).get("results")):
            item=obj(item)
            extra=obj(item.get("extra"))
            rule=item.get("check_id")
            title="Alerta de análise estática; revisar regra e localização"
            # Only Blindora's own rules have fixed messages. Third-party messages may interpolate source code.
            if isinstance(rule,str) and re.search(r"(?:^|\.)blindora-[a-z0-9-]+$",rule):
                rule=rule[rule.rindex("blindora-"):]
                title=safe_text(extra.get("message"),180) or title
            add(rule,item.get("path"),extra.get("severity"),title,line=obj(item.get("start")).get("line"))
    elif tool=="osv-scanner":
        for entry in rows(obj(data).get("results")):
            entry=obj(entry)
            path=obj(entry.get("source")).get("path")
            for package in rows(entry.get("packages")):
                package=obj(package)
                info=obj(package.get("package"))
                scores={}
                for group in rows(package.get("groups")):
                    group=obj(group)
                    for alias in rows(group.get("ids")):
                        scores[str(alias)]=group.get("max_severity")
                for issue in rows(package.get("vulnerabilities")):
                    issue=obj(issue)
                    label=safe_text(obj(issue.get("database_specific")).get("severity"),20)
                    severity=cvss_severity(scores.get(str(issue.get("id")))) or (label or "UNKNOWN")
                    cve=next((a for a in rows(issue.get("aliases")) if isinstance(a,str) and a.startswith("CVE-")),None)
                    summary=safe_text(issue.get("summary"),110)
                    title=(cve+": " if cve else "")+(summary or "Dependência associada a aviso OSV; verificar versões e impacto")
                    add(issue.get("id"),path,severity,title,package=info.get("name"),
                        installed=info.get("version"),fixed=osv_fixed(issue,info.get("name")))
    elif tool=="trivy":
        for entry in rows(obj(data).get("Results")):
            entry=obj(entry)
            for item in rows(entry.get("Vulnerabilities")):
                item=obj(item)
                add(item.get("VulnerabilityID"),entry.get("Target"),item.get("Severity"),
                    safe_text(item.get("Title"),180) or "Dependência vulnerável",
                    package=item.get("PkgName"),installed=item.get("InstalledVersion"),fixed=item.get("FixedVersion"))
            for item in rows(entry.get("Misconfigurations")):
                item=obj(item)
                add(item.get("ID"),entry.get("Target"),item.get("Severity"),
                    safe_text(item.get("Title"),180) or "Configuração a revisar",
                    line=obj(item.get("CauseMetadata")).get("StartLine"))
            for item in rows(entry.get("Secrets")):
                item=obj(item)
                add(item.get("RuleID"),entry.get("Target"),item.get("Severity"),"Possível credencial exposta",line=item.get("StartLine"))
    else:
        raise ValueError("Motor não suportado")
    unique={}
    for item in result:
        key=(item["tool"],item["ruleId"],item["location"],item.get("package"))
        # Repeated matches keep the first line but the highest severity.
        if key not in unique:
            unique[key]=item
        elif RANK[item["severity"]]>RANK[unique[key]["severity"]]:
            unique[key]["severity"]=item["severity"]
    return list(unique.values())

def main():
    parser=argparse.ArgumentParser(description="Converta relatórios locais para o formato Blindora. Nenhum upload automático.")
    parser.add_argument("tool",choices=("opengrep","gitleaks","osv-scanner","trivy"))
    parser.add_argument("report",type=Path)
    parser.add_argument("--root",type=PurePosixPath,help="Pasta auditada, para converter caminhos absolutos em relativos")
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    if args.report.stat().st_size>50*1024*1024:
        parser.error("Relatório excede 50 MiB")
    findings=normalize(args.tool,json.loads(args.report.read_text(encoding="utf-8")),args.root)
    # Keep the server contract explicit; never silently drop excess findings.
    payload={"batches":[{"findings":findings[i:i+100]} for i in range(0,len(findings),100)],"count":len(findings)}
    with args.output.open("x",encoding="utf-8") as out:
        json.dump(payload,out,ensure_ascii=False,indent=2)

if __name__=="__main__":
    main()
