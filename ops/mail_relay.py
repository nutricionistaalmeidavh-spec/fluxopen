"""Optional self-hosted mail relay. Standard library only; operator supplies SMTP.
Bind loopback; use a trusted HTTPS reverse proxy for a remote worker.
"""
import hmac
import json
import os
import re
import smtplib
import ssl
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def build_message(data, sender):
    recipient=data.get("to","")
    if not isinstance(recipient,str) or len(recipient)>254 or not re.fullmatch(r"[^\s<>@,;]+@[^\s<>@,;]+\.[^\s<>@,;]+",recipient):
        raise ValueError("Invalid recipient")
    msg=EmailMessage()
    msg["From"]=sender
    msg["To"]=recipient
    kind=data.get("type")
    if kind in ("verify","recovery"):
        token=data.get("token","")
        if not isinstance(token,str) or not re.fullmatch(r"[a-f0-9]{64}",token): raise ValueError("Invalid token")
        msg["Subject"]="Blindora: código de "+("verificação" if kind=="verify" else "recuperação")
        msg.set_content("Código: "+token+"\nValidade: 30 minutos. Se não solicitou, ignore. Nunca compartilhe o código.")
    elif kind=="digest":
        count=data.get("count")
        if type(count) is not int or not 1<=count<=10000000: raise ValueError("Invalid count")
        msg["Subject"]="Blindora: resumo diário de incidentes"
        msg.set_content(f"Existem {count} incidentes em aberto na sua organização. Entre no painel pelo endereço que você já utiliza e revise os sinais. Um incidente não comprova um ataque.")
    else: raise ValueError("Invalid message type")
    return msg

def smtp_send(msg):
    host=os.environ["BLINDORA_SMTP_HOST"]
    mode=os.environ.get("BLINDORA_SMTP_MODE","starttls")
    port=int(os.environ.get("BLINDORA_SMTP_PORT","465" if mode=="tls" else "587"))
    context=ssl.create_default_context()
    if mode not in ("tls","starttls","local"): raise ValueError("Invalid SMTP mode")
    if mode=="local" and host not in ("localhost","127.0.0.1","::1"): raise ValueError("Cleartext only on loopback")
    conn=smtplib.SMTP_SSL(host,port,timeout=10,context=context) if mode=="tls" else smtplib.SMTP(host,port,timeout=10)
    with conn:
        if mode=="starttls": conn.starttls(context=context)
        if os.environ.get("BLINDORA_SMTP_USER"):
            if mode=="local": raise ValueError("No authentication over cleartext")
            conn.login(os.environ["BLINDORA_SMTP_USER"],os.environ["BLINDORA_SMTP_PASSWORD"])
        refused=conn.send_message(msg)
        if refused: raise RuntimeError("Recipient refused")

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_POST(self):
        if self.path!="/mail": self.send_error(404);return
        auth=self.headers.get("Authorization","")
        expected="Bearer "+os.environ["SAAS_MAIL_SECRET"]
        if not hmac.compare_digest(auth.encode(),expected.encode()): self.send_error(401);return
        try:
            length=int(self.headers.get("Content-Length","0"))
            if not 1<=length<=4096: raise ValueError("Invalid size")
            self.connection.settimeout(15)
            data=json.loads(self.rfile.read(length))
            msg=build_message(data,os.environ["BLINDORA_SMTP_FROM"])
        except (ValueError,TypeError,KeyError,AttributeError,OSError): self.send_error(400);return
        try: smtp_send(msg)
        except (OSError,smtplib.SMTPException,ValueError,KeyError,RuntimeError): self.send_error(502);return
        self.send_response(204);self.end_headers()

if __name__=="__main__":
    if len(os.environ.get("SAAS_MAIL_SECRET",""))<32: raise SystemExit("Configure SAAS_MAIL_SECRET (32+ characters)")
    for key in ("BLINDORA_SMTP_HOST","BLINDORA_SMTP_FROM"):
        if not os.environ.get(key): raise SystemExit("Configure "+key)
    ThreadingHTTPServer(("127.0.0.1",int(os.environ.get("BLINDORA_MAIL_PORT","8790"))),Handler).serve_forever()
