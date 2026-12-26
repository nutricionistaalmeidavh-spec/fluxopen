"""Checks that never send a request to the audited site: public DNS records and version support dates.

Discovered subdomains and lookalike domains are only resolved in DNS. They are not audit targets.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import date
import json
import re
import urllib.error
import urllib.request

import dns.exception
import dns.resolver
import tldextract

# Bundled public suffix list only: no download while auditing.
EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)
MAX_SUBDOMAINS, MAX_LOOKALIKES = 200, 120
# Services where anybody may recreate a released address. GitHub Pages and S3 always resolve, so DNS alone cannot tell.
CLAIMABLE = ("azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net", "blob.core.windows.net",
             "azureedge.net", "azurefd.net", "elasticbeanstalk.com", "herokudns.com", "herokuapp.com")
TLDS = ("com.br", "com", "net", "org", "net.br", "app", "online", "site", "shop", "store")
SWAPS = {"o": "0", "l": "1", "i": "l", "e": "3", "a": "4", "s": "5", "m": "rn", "w": "vv"}
BAIT = ("boleto", "pagamento", "suporte", "login")
# httpx technology name -> endoflife.date product
PRODUCTS = {"php": "php", "nginx": "nginx", "apache http server": "apache-http-server", "wordpress": "wordpress",
            "drupal": "drupal", "joomla": "joomla", "magento": "magento", "jquery": "jquery", "bootstrap": "bootstrap",
            "angularjs": "angularjs", "apache tomcat": "tomcat", "openssl": "openssl"}


class Missing(Exception):
    """The name does not exist (NXDOMAIN)."""


def lookup(name, kind):
    """Records as text; [] when the name exists without that type. Network failures are never read as absence."""
    try:
        answer = dns.resolver.resolve(name, kind, lifetime=8, search=False)
    except dns.resolver.NXDOMAIN:
        raise Missing(name) from None
    except dns.resolver.NoAnswer:
        return []
    if kind == "TXT":
        return [b"".join(row.strings).decode("utf-8", "replace") for row in answer]
    if kind == "MX":
        return [str(row.exchange).rstrip(".").lower() for row in answer if str(row.exchange) != "."]
    return [str(row).rstrip(".").lower() for row in answer]


def records(name, kind, resolve):
    try:
        return resolve(name, kind)
    except Missing:
        return []


def organization(host):
    """Registered domain, or None when the site lives on a shared address such as workers.dev."""
    parts = EXTRACT(host)
    if not parts.domain or not parts.suffix or parts.is_private:
        return None
    return parts.domain + "." + parts.suffix


def finding(tool, rule, severity, title, description, url=""):
    return {"tool": tool, "rule_id": rule, "severity": severity, "title": title[:180], "url": url,
            "description": description[:500]}


def spf_lookups(policy, resolve, seen):
    """DNS lookups needed to evaluate SPF. Above 10 receivers treat the policy as an error."""
    total = 0
    for term in policy.lower().split()[1:]:
        term = term.lstrip("+-~?")
        match = re.match(r"(include:|redirect=|a(?=$|[:/])|mx(?=$|[:/])|ptr(?=$|:)|exists:)(.*)", term)
        if not match:
            continue
        total += 1
        name = match.group(2)
        # Macros depend on each message and cannot be followed.
        if match.group(1) in ("include:", "redirect=") and name and "%" not in name and len(seen) < 20:
            if name in seen:
                continue
            seen.add(name)
            nested = [x for x in records(name, "TXT", resolve) if x.lower().startswith("v=spf1")]
            if nested:
                total += spf_lookups(nested[0], resolve, seen)
    return total


def email(host, resolve=lookup):
    domain = organization(host)
    if not domain:
        return "skipped", [], "O site usa um endereço compartilhado. O e-mail desse domínio não é seu."
    tool, found = "email", []
    receives = bool(records(domain, "MX", resolve))
    spf = [x for x in records(domain, "TXT", resolve) if re.match(r"v=spf1(\s|$)", x, re.I)]
    dmarc = [x for x in records("_dmarc." + domain, "TXT", resolve) if re.match(r"v=DMARC1\s*(;|$)", x, re.I)]
    weight = "medium" if receives else "low"
    if not spf:
        found.append(finding(tool, "spf-ausente", weight, domain + " não diz quem pode enviar e-mail em seu nome (SPF)",
                             "Nenhum registro SPF publicado."))
    elif len(spf) > 1:
        found.append(finding(tool, "spf-duplicado", "medium", domain + " tem mais de um registro SPF",
                             "Com dois registros, os servidores tratam o SPF como inválido."))
    else:
        policy = spf[0].lower()
        final = re.search(r"(?:^|\s)([+?~-]?)all(?:\s|$)", policy)
        if final and final.group(1) in ("", "+"):
            found.append(finding(tool, "spf-aberto", "high", domain + " permite que qualquer servidor envie e-mail (SPF +all)", spf[0]))
        elif final and final.group(1) == "?" or not final and "redirect=" not in policy:
            found.append(finding(tool, "spf-neutro", "low", "O SPF de " + domain + " não recusa remetentes falsos", spf[0]))
        count = spf_lookups(spf[0], resolve, {domain})
        if count > 10:
            found.append(finding(tool, "spf-limite", "medium", "O SPF de " + domain + " passa do limite de 10 consultas",
                                 str(count) + " consultas de DNS. Acima de 10 o SPF falha."))
    if not dmarc:
        found.append(finding(tool, "dmarc-ausente", weight, domain + " não tem proteção contra remetente falso (DMARC)",
                             "Nenhum registro DMARC publicado."))
    elif len(dmarc) > 1:
        found.append(finding(tool, "dmarc-duplicado", "medium", domain + " tem mais de um registro DMARC",
                             "Com dois registros, o DMARC é ignorado."))
    else:
        tags = dict(part.strip().lower().split("=", 1) for part in dmarc[0].split(";") if "=" in part)
        tags = {k.strip(): v.strip() for k, v in tags.items()}
        if tags.get("p") not in ("quarantine", "reject"):
            found.append(finding(tool, "dmarc-observa", "low", "O DMARC de " + domain + " só observa e não bloqueia", dmarc[0]))
    similar, unanswered = lookalikes(domain, resolve)
    if similar:
        found.append(finding(tool, "dominios-parecidos", "info", "Endereços parecidos já registrados: " + ", ".join(similar),
                             "Podem pertencer a outras empresas. A lista não indica fraude."))
    notes = {"dominio": domain, "recebe_email": receives, "spf": spf[:2], "dmarc": dmarc[:2], "parecidos": similar,
             "parecidos_sem_resposta": unanswered,
             "limite": "O DKIM não é conferido: ele depende de um seletor que o DNS não lista."}
    return "ok", found, json.dumps(notes, ensure_ascii=False)


def variations(domain):
    parts = EXTRACT(domain)
    label, suffix = parts.domain, parts.suffix
    result = [label + "." + tld for tld in TLDS]
    result += [label + sep + word + "." + suffix for word in BAIT for sep in ("-", "")]
    # Changing one letter of a very short name only finds unrelated companies.
    if len(label) >= 6:
        typos = []
        for i, letter in enumerate(label):
            if letter in SWAPS:
                typos.append(label[:i] + SWAPS[letter] + label[i + 1:])
            typos.append(label[:i] + label[i + 1:])
            typos.append(label[:i] + letter + label[i:])
            if i + 1 < len(label):
                typos.append(label[:i] + label[i + 1] + letter + label[i + 2:])
        result += [x + "." + suffix for x in typos if re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x)]
    return [x for x in dict.fromkeys(result) if x != domain][:MAX_LOOKALIKES]


def lookalikes(domain, resolve=lookup):
    """Registered lookalikes able to receive e-mail, except those on the same name servers as the audited domain."""
    own = set(records(domain, "NS", resolve))

    def check(name):
        try:
            if not resolve(name, "MX"):
                return None
            return None if own and own == set(resolve(name, "NS")) else name
        except Missing:
            return None
        except dns.exception.DNSException:
            return False
    with ThreadPoolExecutor(8) as pool:
        rows = list(pool.map(check, variations(domain)))
    return [x for x in rows if x][:8], sum(x is False for x in rows)


def abandoned(host, names, resolve=lookup):
    """Subdomains whose CNAME points to a name that no longer exists."""
    names = [n for n in dict.fromkeys([host, "www." + host, *names]) if n == host or n.endswith("." + host)][:MAX_SUBDOMAINS]
    own = organization(host)

    def check(name):
        try:
            target = (resolve(name, "CNAME") or [None])[0]
        except Missing:
            return None
        except dns.exception.DNSException:
            return False
        if not target:
            return None
        try:
            resolve(target, "A")
            return None
        except dns.exception.DNSException:
            return False
        except Missing:
            pass
        base = organization(target)
        if base and base == own:
            return None
        # Not only the address: the whole domain it points to may be free to register.
        free = False
        if base:
            try:
                resolve(base, "SOA")
            except Missing:
                free = True
            except dns.exception.DNSException:
                pass
        known = any(target.endswith("." + x) for x in CLAIMABLE)
        return finding("subdominios", "subdominio-abandonado", "high" if free or known else "medium",
                       name + " aponta para um endereço que não existe mais",
                       "Destino: " + target, "https://" + name + "/")
    with ThreadPoolExecutor(8) as pool:
        rows = list(pool.map(check, names))
    failed = sum(x is False for x in rows)
    notes = {"conferidos": len(names) - failed, "sem_resposta": failed,
             "limite": "Só DNS. Páginas abandonadas no GitHub Pages ou no Amazon S3 não aparecem neste teste."}
    status = "error" if failed == len(names) else "warning" if failed else "ok"
    return status, [x for x in rows if x], json.dumps(notes, ensure_ascii=False)


def fetch_cycles(product):
    request = urllib.request.Request("https://endoflife.date/api/" + product + ".json", headers={"User-Agent": "Blindora/1.0"})
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read(500_000))


def outdated(rows, url, load=fetch_cycles, today=None):
    """Versions already shown by the site in its normal answer, compared with public support dates."""
    today, seen, found, failed = today or date.today(), {}, [], 0
    for row in rows:
        for item in row.get("tech") or [] if isinstance(row, dict) else []:
            name, _, version = str(item).partition(":")
            product = PRODUCTS.get(name.strip().lower())
            if product and re.fullmatch(r"\d+(?:\.\d+){0,3}", version):
                seen[product] = (name.strip(), version)
    for product, (name, version) in seen.items():
        try:
            cycles = load(product)
        except (OSError, ValueError):
            failed += 1
            continue
        cycle = next((c for size in range(version.count(".") + 1, 0, -1) for c in cycles if isinstance(c, dict)
                      and str(c.get("cycle")) == ".".join(version.split(".")[:size])), None)
        end = cycle.get("eol") if cycle else None
        if end is True or isinstance(end, str) and end <= today.isoformat():
            found.append(finding("versoes", "sem-suporte-" + product, "medium", name + " " + version + " não recebe mais correções",
                                 "Fim do suporte: " + (end if isinstance(end, str) else "encerrado") + ". Fonte: endoflife.date", url))
    notes = {"versoes_visiveis": [" ".join(x) for x in seen.values()], "sem_resposta": failed}
    status = "error" if failed and failed == len(seen) else "warning" if failed else "ok"
    return status, found, json.dumps(notes, ensure_ascii=False)
