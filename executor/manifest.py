"""Validation of audit orders sent by a Blindora panel. No secret is shared with the panel:
orders are signed with Ed25519 and the public key is read from an allowlisted HTTPS origin."""
import base64
import json
import re
import time
from urllib.parse import urlsplit
import urllib.request

KEY_PATH = "/.well-known/blindora-executor.json"
CALLBACK_PATH = "/api/executor/callback"
# sqlmap and Nikto are not offered here because of their commercial licensing terms.
PASSIVE = ("zap", "subfinder", "httpx", "katana", "testssl", "email", "subdominios", "versoes", "segredos", "wordpress")
HOSTED = PASSIVE + ("nuclei", "zap-ativo", "dados-abertos", "portas", "contas", "ffuf", "feroxbuster")
MAX_BODY = 8192
REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/(?!\.{1,2}$)[A-Za-z0-9_.-]{1,100}")

class Rejected(ValueError):
    pass

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def b64url(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise Rejected("Codificação inválida")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

def fetch_public_key(origin):
    request = urllib.request.Request(origin + KEY_PATH, headers={"User-Agent": "Blindora-Executor/1.0"})
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=10) as response:
        data = json.loads(response.read(2048))
    if data.get("kty") != "OKP" or data.get("crv") != "Ed25519":
        raise Rejected("Chave pública inválida")
    return b64url(data.get("x"))

def verify(body, origins, load_key=fetch_public_key, now=None):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    now = int(time.time()) if now is None else now
    if not isinstance(body, dict):
        raise Rejected("Pedido inválido")
    payload, signature = body.get("payload"), body.get("signature")
    if not isinstance(payload, str) or len(payload) > MAX_BODY:
        raise Rejected("Pedido inválido")
    try:
        order = json.loads(b64url(payload))
    except (ValueError, UnicodeDecodeError):
        raise Rejected("Pedido inválido") from None
    if not isinstance(order, dict):
        raise Rejected("Pedido inválido")
    origin = order.get("origin")
    parsed = urlsplit(origin) if isinstance(origin, str) else None
    # The allowlist is checked before any network access.
    if not parsed or parsed.scheme != "https" or origin not in origins:
        raise Rejected("Painel não autorizado")
    try:
        Ed25519PublicKey.from_public_bytes(load_key(origin)).verify(b64url(signature), payload.encode())
    except (InvalidSignature, OSError, ValueError):
        raise Rejected("Assinatura inválida") from None
    issued, expires = order.get("issued"), order.get("expires")
    if type(issued) is not int or type(expires) is not int or not issued - 60 <= now <= expires or expires - issued > 900:
        raise Rejected("Pedido expirado")
    if not re.fullmatch(r"[a-f0-9]{32}", str(order.get("id", ""))) or not re.fullmatch(r"[a-f0-9]{64}", str(order.get("token", ""))):
        raise Rejected("Identificador inválido")
    if order.get("kind") == "repository":
        name, access = order.get("repository"), order.get("access")
        if not isinstance(name, str) or not REPOSITORY.fullmatch(name):
            raise Rejected("Repositório inválido")
        if not isinstance(access, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{20,1000}", access):
            raise Rejected("Acesso ao repositório inválido")
        return {"kind": "repository", "repository": name, "access": access, **{key: order[key] for key in ("id", "origin", "token")}}
    tools, mode = order.get("tools"), order.get("mode")
    if not isinstance(tools, list) or not tools or len(set(map(str, tools))) != len(tools) or any(t not in HOSTED for t in tools):
        raise Rejected("Ferramenta não disponível neste executor")
    if mode not in ("passive", "active") or (mode == "passive" and any(t not in PASSIVE for t in tools)):
        raise Rejected("Modo inválido")
    accounts = order.get("accounts") or []
    if ("contas" in tools) != bool(accounts) or accounts and not (
            isinstance(accounts, list) and len(accounts) == 2 and all(
                isinstance(x, dict) and all(isinstance(x.get(k), str) and 0 < len(x[k]) <= 254 for k in ("email", "password")) for x in accounts)):
        raise Rejected("Contas de teste inválidas")
    return {**{key: order[key] for key in ("id", "url", "tools", "mode", "origin", "token")},
            "owned": mode == "active" and order.get("owned") is True,
            "server": mode == "active" and order.get("server") is True, "accounts": accounts}
