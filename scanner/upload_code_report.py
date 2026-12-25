"""Explicit upload of sanitized local scanner reports to a Blindora workspace."""
import argparse
import json
import os
from pathlib import Path
import re
import urllib.request
from urllib.parse import urlsplit

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("Redirecionamento recusado")

def upload(base, token, data, asset=None, commit=""):
    u=urlsplit(base)
    if u.scheme!="https" or not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ("","/"):
        raise ValueError("Informe a origem HTTPS da Blindora")
    if not re.fullmatch(r"[a-f0-9]{64}",token):
        raise ValueError("Credencial do runner inválida")
    if not isinstance(data,dict) or not isinstance(data.get("modules"),list):
        raise ValueError("Use o relatório gerado por local_code_runner")
    batches=data.get("batches")
    if not isinstance(batches,list):
        raise ValueError("Lotes inválidos")
    opener=urllib.request.build_opener(NoRedirect())
    def post(path, payload):
        body=json.dumps(payload,ensure_ascii=False).encode("utf-8")
        request=urllib.request.Request(base.rstrip("/")+"/api/saas/runner/"+path,data=body,headers={"Content-Type":"application/json","Authorization":"Bearer "+token},method="POST")
        with opener.open(request,timeout=30) as response:
            return json.load(response)
    modules=[{k:m[k] for k in ("tool","status","findings") if k in m} for m in data["modules"]]
    # Only send the normalized contract, not scanner-native reports or source snippets.
    report=post("report",{"assetId":asset,"commitSha":commit,"modules":modules})
    count=0
    for batch in batches:
        findings=batch["findings"]
        for i in range(0,len(findings),40):
            rows=[{k:f[k] for k in ("tool","ruleId","location","severity","title","package","installed","fixed","line") if k in f} for f in findings[i:i+40]]
            count+=post("findings",{"reportId":report["id"],"findings":rows})["accepted"]
    return {"reportId":report["id"],"accepted":count}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report",type=Path)
    parser.add_argument("--origin",required=True)
    parser.add_argument("--asset")
    parser.add_argument("--commit",default="")
    parser.add_argument("--confirm-upload",action="store_true",required=True)
    args=parser.parse_args()
    if args.report.stat().st_size>10*1024*1024:
        parser.error("Relatório muito grande")
    try:
        result=upload(args.origin,os.environ.get("FLUXOPEN_RUNNER_TOKEN",""),json.loads(args.report.read_text()),args.asset,args.commit)
    except Exception as exc:
        # Never print request headers, tokens, raw reports or server bodies.
        parser.error("Falha no envio: "+type(exc).__name__)
    print(json.dumps(result))

if __name__=="__main__":
    main()
