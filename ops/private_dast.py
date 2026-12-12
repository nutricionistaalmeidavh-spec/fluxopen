"""Private, offline-lab passive web audit. Requires operator-installed Docker and ZAP image.
Only a single authorized target container on an internal Docker bridge is supported.
Never dispatches to GitHub Actions or uploads raw output.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import uuid

def docker_json(*args):
    return json.loads(subprocess.check_output(["docker",*args],timeout=20,text=True,stderr=subprocess.DEVNULL))

def validate(network, container, name, port):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",name):
        raise ValueError("Nome de rede inválido")
    if network.get("Name")!=name or network.get("Driver")!="bridge" or network.get("Internal") is not True or network.get("Ingress"):
        raise ValueError("Exige bridge interna e dedicada")
    if not container.get("State",{}).get("Running"):
        raise ValueError("Alvo precisa estar em execução")
    settings=container.get("NetworkSettings",{})
    attached=settings.get("Networks",{})
    if set(attached)!={name} or set(network.get("Containers",{}))!={container["Id"]}:
        raise ValueError("Rede precisa conter exclusivamente o alvo, sem outras conexões")
    if settings.get("Ports") and any(settings["Ports"].values()):
        raise ValueError("Alvo não pode publicar portas")
    if container.get("HostConfig",{}).get("Privileged"):
        raise ValueError("Alvo privilegiado não suportado")
    ip=ipaddress.IPv4Address(attached[name]["IPAddress"])
    if not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
        raise ValueError("Endereço privado inválido")
    if not isinstance(port,int) or not 1<=port<=65535:
        raise ValueError("Porta inválida")
    return "http://"+str(ip)+":"+str(port)

def execute(network_name,target,port,image,output):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",target):
        raise ValueError("Nome do alvo inválido")
    if not re.fullmatch(r"[a-z0-9./:_-]+@sha256:[a-f0-9]{64}",image):
        raise ValueError("Informe imagem ZAP local fixada por digest")
    if output.exists(): raise ValueError("Saída já existe")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",network_name):
        raise ValueError("Nome de rede inválido")
    network=docker_json("network","inspect",network_name)[0]
    container=docker_json("container","inspect",target)[0]
    url=validate(network,container,network_name,port)
    with tempfile.TemporaryDirectory(prefix="blindora-dast-") as temp:
        # Writable directory is temporary and contains no repository or credentials.
        os.chmod(temp,0o777)
        name="blindora-audit-"+uuid.uuid4().hex
        args=["docker","run","--rm","--name",name,"--pull","never","--network",network_name,
              "--cap-drop","ALL","--security-opt","no-new-privileges",
              "--memory","2g","--cpus","2","--pids-limit","256",
              "--mount","type=bind,src="+temp+",dst=/zap/wrk",image,
              "zap-baseline.py","-t",url,"-m","1","-J","report.json"]
        try:
            proc=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=300)
        except subprocess.TimeoutExpired:
            subprocess.run(["docker","rm","-f",name],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20,check=False)
            raise RuntimeError("Auditoria excedeu o limite; verifique o container no Docker")
        report=Path(temp)/"report.json"
        if proc.returncode not in (0,1,2) or not report.is_file() or report.is_symlink() or report.stat().st_size>20*1024*1024:
            raise RuntimeError("Execução incompleta; não interprete como ausência de risco")
        data=json.loads(report.read_text(encoding="utf-8"))
        fd=os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            json.dump(data,f,ensure_ascii=False)
        return proc.returncode

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--network",required=True);p.add_argument("--target",required=True)
    p.add_argument("--port",required=True,type=int);p.add_argument("--image",required=True)
    p.add_argument("--output",required=True,type=Path);p.add_argument("--authorized",action="store_true",required=True)
    a=p.parse_args()
    return execute(a.network,a.target,a.port,a.image,a.output)
if __name__=="__main__": raise SystemExit(main())
