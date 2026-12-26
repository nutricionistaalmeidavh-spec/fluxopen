"""Doors and panels open to the internet. A plain connection to a short list, reading at most the greeting.

No command and no password is sent. Shared servers and content networks are never tested: they belong to other people.
"""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import re
import socket
from urllib.parse import urlsplit

from scanner.open_data import finding, http

HIGH, MEDIUM = "high", "medium"
PORTS = {
    1433: ("Banco de dados SQL Server", HIGH), 1521: ("Banco de dados Oracle", HIGH), 3306: ("Banco de dados MySQL", HIGH),
    5432: ("Banco de dados PostgreSQL", HIGH), 6379: ("Banco de dados Redis", HIGH), 27017: ("Banco de dados MongoDB", HIGH),
    9200: ("Banco de busca Elasticsearch", HIGH), 5984: ("Banco de dados CouchDB", HIGH), 11211: ("Memória Memcached", HIGH),
    3389: ("Área de trabalho remota do Windows", HIGH), 5900: ("Tela remota VNC", HIGH), 445: ("Pastas compartilhadas do Windows", HIGH),
    23: ("Acesso remoto Telnet, sem criptografia", HIGH), 2375: ("Controle do Docker sem proteção", HIGH),
    10250: ("Controle do Kubernetes", HIGH), 2049: ("Pastas compartilhadas NFS", HIGH), 5985: ("Administração remota do Windows", HIGH),
    21: ("Envio de arquivos FTP", MEDIUM), 5601: ("Painel Kibana", MEDIUM), 9000: ("Painel de administração na porta 9000", MEDIUM),
    15672: ("Painel RabbitMQ", MEDIUM), 10000: ("Painel Webmin", MEDIUM),
}
# If these answer, a firewall is answering for every door and the test would only produce false alarms.
CANARIES = (47811, 52963)
CLOUDFLARE = [ipaddress.ip_network(x) for x in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22")]
SHARED = re.compile(r"(?:cloudfront\.net|akamai\w*\.\w+|fastly\.net|fastlylb\.net|edgecastcdn\.net|vercel[\w-]*\.\w+|netlify\.\w+|github\.io|"
                    r"githubusercontent\.com|1e100\.net|googlehosted\.com|googleusercontent\.com|azureedge\.net|azurewebsites\.net|herokuapp\.com|"
                    r"wixdns\.net|squarespace\.com|shopify\.com|myshopify\.com|hstgr\.\w+|hostinger\.\w+|main-hosting\.eu|hostgator\.\w+(?:\.br)?|"
                    r"websitewelcome\.com|locaweb\.com\.br|kinghost\.net|uolhost\.\w+(?:\.br)?|umbler\.\w+|bluehost\.com|secureserver\.net|"
                    r"unifiedlayer\.com|elb\.amazonaws\.com|onrender\.com|fly\.dev|railway\.app|lovable\.app)\.?$", re.I)
PANELS = (("/phpmyadmin/", "phpMyAdmin", rb"phpMyAdmin"), ("/adminer.php", "Adminer", rb"Adminer|adminer"),
          ("/pgadmin4/", "pgAdmin", rb"pgAdmin"), ("/server-status", "Estado do servidor Apache", rb"Apache Server Status"),
          ("/actuator/env", "Configuração do Spring", rb'"propertySources"'), ("/telescope/requests", "Laravel Telescope", rb"Telescope"),
          ("/phpinfo.php", "Configuração do PHP", rb"PHP Version"))


def lookup(host):
    """Public addresses and every name linked to them."""
    name, aliases, addresses = socket.gethostbyname_ex(host)
    names = [name, *aliases]
    for address in addresses[:2]:
        try:
            names.append(socket.gethostbyaddr(address)[0])
        except OSError:
            pass
    return addresses, names


def connect(address, port, timeout=2.5):
    """None when closed; otherwise what the service says by itself."""
    try:
        with socket.create_connection((address, port), timeout) as link:
            link.settimeout(1.5)
            try:
                return link.recv(80)
            except OSError:
                return b""
    except OSError:
        return None


def shared(addresses, names):
    return any(ipaddress.ip_address(a) in net for a in addresses for net in CLOUDFLARE) or any(SHARED.search(n) for n in names)


def panels(origin, fetch):
    found, failed = [], 0
    for path, label, sign in PANELS:
        try:
            status, _, body = fetch("GET", origin + path, None, None, 60000)
        except OSError:
            failed += 1
            continue
        if status == 200 and re.search(sign, body):
            found.append(finding("portas", "painel-" + path.strip("/").replace("/", "-"), HIGH, "Painel de administração aberto a todos: " + label,
                                 "A página respondeu a quem não tem acesso. Nenhuma senha foi testada.", origin + path))
    return found, failed


def check(target, own_server, fetch=http, find=lookup, dial=connect):
    parts = urlsplit(target)
    found, failed = panels(parts.scheme + "://" + parts.netloc, fetch)
    notes = {"paineis_testados": len(PANELS), "sem_resposta": failed}
    if not own_server:
        notes["portas"] = "Não testadas: faltou confirmar que o servidor é só do responsável."
        return "warning" if failed else "ok", found, json.dumps(notes, ensure_ascii=False)
    try:
        addresses, names = find(parts.hostname)
    except OSError:
        addresses, names = [], []
    addresses = [a for a in addresses if ipaddress.ip_address(a).is_global][:1]
    if not addresses:  # The panels already found are kept.
        notes["portas"] = "Não testadas: não encontrei um endereço público do servidor."
        return "warning", found, json.dumps(notes, ensure_ascii=False)
    if shared(addresses, names):
        notes["portas"] = "Não testadas: o site está atrás de uma rede de distribuição ou de uma hospedagem compartilhada."
        return "warning" if failed else "ok", found, json.dumps(notes, ensure_ascii=False)
    address = addresses[0]
    if any(dial(address, port) is not None for port in CANARIES):
        notes["portas"] = "Não foi possível testar: o servidor responde em qualquer porta."
        return "warning", found, json.dumps(notes, ensure_ascii=False)
    with ThreadPoolExecutor(4) as pool:
        answers = dict(zip(PORTS, pool.map(lambda port: dial(address, port), PORTS)))
    for port, answer in answers.items():
        if answer is None:
            continue
        label, severity = PORTS[port]
        found.append(finding("portas", "porta-" + str(port), severity, label + " aberto para a internet (porta " + str(port) + ")",
                             "O teste só abriu a conexão. Nenhuma senha foi testada.", target))
    notes["portas_testadas"] = len(PORTS)
    notes["limite"] = "Só o endereço do site. Banco em outro servidor não é testado."
    return "warning" if failed else "ok", found, json.dumps(notes, ensure_ascii=False)
