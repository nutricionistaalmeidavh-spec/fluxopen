"""Explicitly configured, stdlib-only collector. No downloads, remote commands or auto-install."""
import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
import platform
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def event(source, kind, severity, summary, identity, observed=None, **metrics):
    observed = int(time.time()) if observed is None else observed
    return dict(id=hashlib.sha256(identity.encode()).hexdigest(), source=source,
                kind=kind, severity=severity, summary=summary, observed=observed, **metrics)

def observed_at(row):
    for key in ("timestamp", "TimeCreated", "unixTime"):
        value = row.get(key)
        if value is None: continue
        try:
            if isinstance(value, (int,float)) or str(value).isdigit():
                return int(value)
            dt=datetime.fromisoformat(str(value).replace("Z","+00:00"))
            if dt.tzinfo is not None: return int(dt.timestamp())
        except (ValueError,OverflowError,TypeError): pass
    return int(time.time())

def convert(source, row, observed=None):
    """Do not copy raw logs, IPs, command lines, file paths or usernames."""
    identity = json.dumps(row, sort_keys=True, ensure_ascii=True)
    observed = observed_at(row) if observed is None else observed
    if source == "suricata":
        if row.get("event_type") != "alert": return None
        a = row.get("alert") or {}
        severity = {1:"high",2:"medium",3:"low"}.get(a.get("severity"),"info")
        return event(source,"alert",severity,"Suricata assinatura "+str(int(a["signature_id"])),identity,observed)
    if source == "wazuh":
        rule = row.get("rule") or {}
        level = int(rule["level"])
        severity = "critical" if level>=14 else "high" if level>=10 else "medium" if level>=5 else "low"
        return event(source,"alert",severity,"Wazuh regra "+str(int(rule["id"])),identity,observed)
    if source == "osquery":
        if not isinstance(row.get("name"),str): return None
        return event(source,"inventory","info","Resultado de consulta osquery",identity,observed)
    if source == "defender":
        eid = int(row["Id"])
        if eid not in (1116,1117,1118,1119,5001,5007): return None
        return event(source,"alert","high" if eid in (1116,1118,1119,5001) else "info","Microsoft Defender evento "+str(eid),identity,observed)
    raise ValueError("Fonte JSON não suportada")

def probe(url):
    u=urllib.parse.urlsplit(url)
    if u.scheme not in ("http","https") or not u.hostname or u.username or u.password or u.query or u.fragment:
        raise ValueError("URL inválida")
    started=time.monotonic()
    c=(http.client.HTTPSConnection if u.scheme=="https" else http.client.HTTPConnection)(u.hostname,u.port,timeout=10)
    metrics={}
    try:
        c.connect()
        if u.scheme=="https":
            cert=c.sock.getpeercert()
            metrics["expiresAt"]=int(ssl.cert_time_to_seconds(cert["notAfter"]))
        c.request("HEAD",u.path or "/")
        response=c.getresponse()
        metrics["statusCode"]=response.status
        severity="high" if response.status>=500 else "medium" if response.status>=400 else "info"
        summary="HTTP "+str(response.status)
        if metrics.get("expiresAt",4102444800)<time.time()+14*86400:
            severity="high";summary+="; certificado próximo do vencimento"
    except (OSError,http.client.HTTPException):
        severity="high";summary="Falha HTTP/TLS"
    finally: c.close()
    metrics["latencyMs"]=min(120000,int((time.monotonic()-started)*1000))
    return event("monitor","http",severity,summary,url+str(time.time_ns()),**metrics)

def upload(events):
    origin=os.environ["BLINDORA_ORIGIN"].rstrip("/")
    u=urllib.parse.urlsplit(origin)
    if u.username or u.password or u.path or u.query or u.fragment or not (u.scheme=="https" or (u.scheme=="http" and u.hostname=="localhost")):
        raise ValueError("BLINDORA_ORIGIN exige HTTPS ou localhost")
    secret=os.environ["BLINDORA_AGENT_TOKEN"]
    if len(secret)!=64 or any(x not in "0123456789abcdef" for x in secret):
        raise ValueError("Credencial inválida")
    opener=urllib.request.build_opener(NoRedirect())
    for i in range(0,len(events),20):
        req=urllib.request.Request(origin+"/api/saas/security/events",data=json.dumps({"events":events[i:i+20]}).encode(),headers={"Authorization":"Bearer "+secret,"Content-Type":"application/json"},method="POST")
        with opener.open(req,timeout=20) as response:
            if response.status!=200: raise RuntimeError("Envio rejeitado")
    return len(events)

def windows_events(channel, ids):
    script = ("$ErrorActionPreference='Stop'; try { Get-WinEvent -FilterHashtable "
              "@{LogName='"+channel+"'; Id="+",".join(str(i) for i in ids)+
              "; StartTime=(Get-Date).AddMinutes(-15)} -MaxEvents 500 | ForEach-Object { "
              "@{Id=$_.Id; RecordId=$_.RecordId; TimeCreated=$_.TimeCreated.ToUniversalTime().ToString('o')} "
              "| ConvertTo-Json -Compress } } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { exit 1 } }")
    proc=subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-Command",script],
                        capture_output=True,timeout=30,check=True)
    return [json.loads(line) for line in proc.stdout.decode("utf-8-sig").splitlines() if line.strip()]

def local_security():
    result=[]
    try:
        if platform.system()=="Windows":
            for row in windows_events("Security",[4625,1102]):
                eid=int(row["Id"])
                result.append(event("agent","security","high" if eid==1102 else "medium",
                                    "Windows: log de segurança limpo" if eid==1102 else "Windows: falha de autenticação",
                                    json.dumps(row,sort_keys=True),observed_at(row)))
        elif platform.system()=="Linux":
            proc=subprocess.run(["journalctl","--since=-15min","--no-pager","-o","json","-n","500",
                                 "-t","sshd","-t","sshd-session","-t","sudo"],capture_output=True,timeout=30,check=True)
            for line in proc.stdout.splitlines():
                row=json.loads(line)
                message=str(row.get("MESSAGE","")).lower()
                if not any(m in message for m in ("failed password","authentication failure","invalid user","not in sudoers","incorrect password attempt")): continue
                stamp=int(row.get("__REALTIME_TIMESTAMP",str(int(time.time()*1000000))))//1000000
                result.append(event("agent","security","medium","Linux: falha de autenticação ou autorização",
                                    str(row.get("__CURSOR",hashlib.sha256(line).hexdigest())),stamp))
        else:
            raise ValueError("Sistema sem integração")
    except (OSError,subprocess.SubprocessError,ValueError,KeyError):
        result.append(event("agent","security","medium","Coleta de segurança do sistema indisponível","error"+str(time.time_ns())))
    return result

def collect(args):
    if args.source=="agent":
        summary="Sistema "+platform.system()+" "+platform.release()+" / "+platform.machine()+" / CPUs: "+str(os.cpu_count() or 0)
        return [event("agent","inventory","info",summary,"inventory"+str(time.time_ns()))]+(local_security() if args.system_events else [])
    if args.source=="monitor":
        if not args.url or not args.authorized: raise ValueError("URL e autorização explícita obrigatórias")
        return [probe(args.url)]
    if args.source=="defender" and not args.file and platform.system()=="Windows":
        return [e for row in windows_events("Microsoft-Windows-Windows Defender/Operational",[1116,1117,1118,1119,5001,5007]) if (e:=convert("defender",row)) is not None]
    if not args.file: raise ValueError("Arquivo local obrigatório")
    result=[]
    with Path(args.file).open(encoding="utf-8-sig") as f:
        for line in f:
            if len(line)>262144: raise ValueError("Linha acima do limite")
            line=line.strip()
            if not line: continue
            if args.source=="clamav":
                if not line.endswith(" FOUND"): continue
                e=event("clamav","alert","high","ClamAV detectou ameaça",line)
            else:
                e=convert(args.source,json.loads(line))
            if e: result.append(e)
            if len(result)>1000: raise ValueError("Limite de 1000 eventos por execução; divida o arquivo")
    return result

def main():
    p=argparse.ArgumentParser()
    p.add_argument("source",choices=["agent","monitor","wazuh","osquery","suricata","clamav","defender"])
    p.add_argument("--file");p.add_argument("--url");p.add_argument("--authorized",action="store_true")
    p.add_argument("--confirm-upload",action="store_true")
    p.add_argument("--system-events",action="store_true",help="Coletar falhas locais de autenticação (agente)")
    p.add_argument("--interval",type=int,default=0,help="Repetir a coleta em segundos, mínimo 60")
    args=p.parse_args()
    if not args.confirm_upload: p.error("Envio explícito exige --confirm-upload")
    if args.interval and not 60<=args.interval<=3600: p.error("Intervalo entre 60 e 3600 segundos")
    if args.system_events and args.source!="agent": p.error("--system-events exige agent")
    pending=None
    while True:
        try:
            if pending is None:
                collected=collect(args)
                threshold=int(time.time())-30*86400
                pending=[e for e in collected if threshold<=e["observed"]<=int(time.time())+300]
                if len(pending)!=len(collected): print("Eventos fora da janela descartados:",len(collected)-len(pending),file=sys.stderr)
            print("Eventos enviados:",upload(pending),flush=True)
            pending=None
        except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as exc:
            print("Falha de coleta/envio:",type(exc).__name__,file=sys.stderr,flush=True)
            if not args.interval: return 1
            # A failed batch is retried with the same IDs while the process is running.
        if not args.interval: return 0
        time.sleep(args.interval)

if __name__=="__main__": raise SystemExit(main())
