"""WordPress seen from outside: version, plugins and records that should not be public. Only GET, nothing is changed.

Versions are compared with the public WordPress.org service, free and without a key. Known flaws of the installed
plugins are tested by Nuclei in the full audit, with the templates that name each plugin.
"""
from concurrent.futures import ThreadPoolExecutor
import json
import re
import time
from urllib.parse import quote, urlsplit

from scanner.open_data import CODE_FILE, collect, finding, http

SLUG_FILE = "wordpress-plugins.txt"
API = "https://api.wordpress.org/"
MAX_PLUGINS = 25


def number(version):
    return tuple(int(x) for x in re.findall(r"\d+", version)[:4])


def read_json(fetch, url):
    # Closed and unknown plugins answer 404 with the reason in the body, which http() drops: ask for it anyway.
    status, _, body = fetch("GET", url)
    try:
        data = json.loads(body)
    except ValueError:
        return status, None
    return status, data if isinstance(data, dict) else None


def core(origin, html, fetch):
    found = re.search(r"<meta[^>]+generator[^>]+WordPress (\d+\.\d+(?:\.\d+)?)", html, re.I)
    if not found:
        status, _, body = fetch("GET", origin + "/feed/")
        found = re.search(r"<generator>https?://wordpress\.org/\?v=(\d+\.\d+(?:\.\d+)?)", body.decode("utf-8", "replace")) if status == 200 else None
    return found.group(1) if found else None


def plugin(origin, slug, fetch):
    """(finding or None, was it possible to compare)."""
    status, _, body = fetch("GET", origin + "/wp-content/plugins/" + slug + "/readme.txt")
    text = body.decode("utf-8", "replace") if status == 200 and body.lstrip()[:1] != b"<" else ""
    installed = re.search(r"^\s*Stable tag:\s*(\d[\w.]*)", text, re.I | re.M)
    installed = installed.group(1) if installed else None
    status, data = read_json(fetch, API + "plugins/info/1.2/?action=plugin_information&request%5Bslug%5D=" + quote(slug)
                             + "&request%5Bfields%5D%5Bsections%5D=0&request%5Bfields%5D%5Bversions%5D=0")
    if data is None:
        return None, False
    where = origin + "/wp-content/plugins/" + slug + "/"
    if data.get("closed") or data.get("error") == "closed":
        security = "security" in str(data.get("reason", ""))
        return finding("wordpress", "plugin-removido-" + slug, "high" if security else "medium",
                       "Plugin retirado da loja oficial" + (" por falha de segurança" if security else "") + ": " + slug,
                       "Não recebe mais atualizações pela loja do WordPress.", where), True
    current = data.get("version")
    if not isinstance(current, str) or not re.match(r"\d", current):
        return None, False  # Paid or custom plugin: the official store does not know it.
    if installed and number(installed) < number(current):
        return finding("wordpress", "plugin-antigo-" + slug, "medium", "Plugin desatualizado: " + slug + " " + installed + ", atual " + current,
                       "A versão vem do arquivo de texto do próprio plugin.", where), True
    updated = re.match(r"(\d{4})-(\d\d)", str(data.get("last_updated", "")))
    now = time.gmtime()
    if updated and (now.tm_year - int(updated.group(1))) * 12 + now.tm_mon - int(updated.group(2)) > 24:
        return finding("wordpress", "plugin-parado-" + slug, "low", "Plugin sem atualização há mais de 2 anos: " + slug,
                       "Última atualização em " + updated.group(2) + "/" + updated.group(1) + ".", where), True
    return None, bool(installed)


def check(target, root, fetch=http):
    path = root / CODE_FILE
    page, files = json.loads(path.read_text()) if path.exists() else collect(target, fetch)
    parts = urlsplit(page)
    origin, html = parts.scheme + "://" + parts.netloc, files.get(page, "")
    if not re.search(r"/wp-(?:content|includes)/", html):
        return "ok", [], "O site não mostra sinais de WordPress."
    found, failed = [], 0
    version = core(origin, html, fetch)
    if version:
        _, known = read_json(fetch, API + "core/stable-check/1.0/")
        state = (known or {}).get(version)
        failed += known is None
        if state == "insecure":
            found.append(finding("wordpress", "wordpress-inseguro", "high", "WordPress " + version + " tem falhas de segurança conhecidas",
                                 "O próprio WordPress marca esta versão como insegura.", origin + "/"))
        elif state == "outdated":
            found.append(finding("wordpress", "wordpress-antigo", "low", "WordPress " + version + " não é a versão mais nova", "", origin + "/"))
    slugs = sorted(set(re.findall(r"/wp-content/plugins/([a-z0-9][a-z0-9_-]{1,80})/", html)))[:MAX_PLUGINS]
    # Nuclei uses this list to test the flaws of these plugins, whatever their year.
    (root / SLUG_FILE).write_text("\n".join(slugs))
    unknown = 0
    with ThreadPoolExecutor(4) as pool:
        def one(slug):
            try:
                return plugin(origin, slug, fetch)
            except OSError:
                return None, None
        for item, compared in pool.map(one, slugs):
            found += [item] if item else []
            failed += compared is None
            unknown += compared is False
    status, headers, body = fetch("GET", origin + "/wp-json/wp/v2/users?per_page=5&_fields=slug")
    try:
        users = json.loads(body) if status == 200 else []
    except ValueError:
        users = []
    if isinstance(users, list) and any(isinstance(x, dict) and x.get("slug") for x in users):
        found.append(finding("wordpress", "usuarios-publicos", "low", "O WordPress mostra os nomes de usuário",
                             "Ajuda quem tenta adivinhar senhas. Os nomes não foram guardados.", origin + "/wp-json/wp/v2/users"))
    status, _, body = fetch("GET", origin + "/wp-content/debug.log", None, None, 4000)
    if status == 200 and re.search(rb"\[\d\d-\w{3}-\d{4}[^\]]*\] PHP ", body):
        found.append(finding("wordpress", "registro-de-erros", "high", "O registro de erros do WordPress está aberto",
                             "Mostra caminhos e, às vezes, dados do sistema. O conteúdo não foi guardado.", origin + "/wp-content/debug.log"))
    notes = {"versao": version or "não informada", "plugins_vistos": len(slugs), "plugins_sem_comparacao": unknown, "sem_resposta": failed,
             "limite": "Só aparecem os plugins que a página inicial usa."}
    return "warning" if failed else "ok", found, json.dumps(notes, ensure_ascii=False)
