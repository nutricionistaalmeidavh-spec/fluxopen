"""What the site already hands to every visitor: secret keys left in its code and data that answers without login.

Nothing is written, changed or deleted. Secret values and record contents never leave this module: a finding carries
only the kind of key, the table or route name, how many records answered and the names of the fields.
"""
import base64
from concurrent.futures import ThreadPoolExecutor
import json
import re
import time
from urllib.error import HTTPError
from urllib.parse import quote, urljoin, urlsplit
import urllib.request

AGENT = "Blindora-Auditoria/1.0 (+https://blindora.artisys.dev/denuncia)"
MAX_FILES, MAX_FILE, MAX_TOTAL = 40, 3_000_000, 12_000_000
MAX_NAMES, MAX_ROUTES, MAX_ANSWER = 40, 40, 1_000_000
CODE_FILE = "site-code.json"

SECRETS = (
    ("supabase", "Supabase, chave de administrador", r"\bsb_secret_[A-Za-z0-9_-]{20,}"),
    ("chave-privada", "Chave privada de servidor", r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----(?:\\n|\s)*[A-Za-z0-9+/]{40}"),
    ("stripe", "Stripe, chave secreta", r"\b[sr]k_live_[A-Za-z0-9]{20,}"),
    ("mercado-pago", "Mercado Pago, chave que movimenta a conta", r"\bAPP_USR-\d{10,}-\d{6}-[a-f0-9]{32}-\d+"),
    ("asaas", "Asaas, chave da conta", r"\$aact_[A-Za-z0-9_:=+/-]{40,}"),
    ("ia", "Chave paga de inteligência artificial", r"\bsk-(?:proj|svcacct|ant-[a-z0-9]+)-[A-Za-z0-9_-]{30,}"),
    ("email", "Serviço de envio de e-mail", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}|\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}"),
    ("github", "GitHub, chave de acesso", r"\bgh[pousr]_[A-Za-z0-9]{36}|\bgithub_pat_[A-Za-z0-9_]{60,}"),
    ("cloudflare", "Cloudflare, chave de acesso", r"\bcf(?:ut|at|k)_[A-Za-z0-9]{40,}|(?i:cloudflare_api_token|cf_api_token)[\"']?\s*[:=]\s*[\"'][A-Za-z0-9_-]{40}[\"']"),
    ("telegram", "Telegram, chave de robô", r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b"),
)
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{20,}")
SENSITIVE = re.compile(r"client|customer|user|usuario|profile|perfil|pedido|order|payment|pagamento|pacient|patient|lead|"
                       r"conta(?:to|ct)|endereco|address|messag|mensage|invoice|fatura|boleto|funcionario|employee|document|"
                       r"prontuario|senha|password|token|session|sessao|agenda|appointment|consulta|venda|sale|account|"
                       r"member|membro|aluno|student|licen[cs]", re.I)
SECRET_FIELD = re.compile(r"(?:^|_)(?:senha|password|passwd|salt|secret|cpf|rg|cnh|ssn|cartao|card_?number|cvv|prontuario|diagnostic\w*)(?:$|_)", re.I)
PERSONAL_FIELD = re.compile(r"(?:^|_)(?:e_?mail|telefone|phone|celular|whatsapp|endereco|address|nascimento|birth\w*)(?:$|_)", re.I)
# A GET should change nothing, but careless systems exist: routes that sound like an action are never called.
ACTION = re.compile(r"(?:^|[/_.-])(?i:log_?-?out|log_?-?off|sign_?-?out|sair|delete|del|remove|remover|excluir|apagar|cancel|cancelar|"
                    r"send|enviar|reset|webhooks?|callback|cron|sync|run|seed|migrate|pay|pagar|checkout|refund|estornar|"
                    r"unsubscribe|create|criar|update|atualizar|approve|aprovar|start|stop|restart|deploy|purge|clear|limpar)"
                    r"(?=$|[/_.-]|[A-Z])")
SECRET_FILES = (".dev.vars", ".env", ".env.local", ".env.production")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def http(method, url, headers=None, body=None, limit=MAX_FILE, timeout=8):
    """(status, headers, bytes). Redirects are returned, never followed."""
    request = urllib.request.Request(url, data=body, method=method, headers={"User-Agent": AGENT, **(headers or {})})
    opener = urllib.request.build_opener(NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.headers, response.read(limit)
    except HTTPError as exc:
        return exc.code, exc.headers, exc.read(20_000)


def finding(tool, rule, severity, title, description, url):
    return {"tool": tool, "rule_id": rule[:120], "severity": severity, "title": title[:180], "url": url,
            "description": description[:500]}


def collect(target, fetch=http, seconds=40):
    """The page and its own scripts. Files of other companies are not read."""
    end, base = time.time() + seconds, urlsplit(target)
    status, headers, body = fetch("GET", target)
    page, host = target, base.hostname
    if status in (301, 302, 303, 307, 308):
        moved = urljoin(target, headers.get("Location") or "")
        # Only http to https and the "www" of the same address, which the customer also controls.
        if urlsplit(moved).hostname in (host, "www." + host) and urlsplit(moved).scheme == "https":
            page, host = moved, urlsplit(moved).hostname
            status, headers, body = fetch("GET", page)
    if status != 200:
        raise OSError("HTTP " + str(status))
    files, queue, seen, total = {page: body.decode("utf-8", "replace")}, [], {page}, len(body)

    def add(found, origin):
        for value in found:
            url = urljoin(origin, value).split("#")[0]
            parts = urlsplit(url)
            if parts.scheme in ("http", "https") and parts.hostname == host and parts.port == urlsplit(page).port \
                    and url not in seen and len(seen) <= MAX_FILES:
                seen.add(url)
                queue.append(url)

    html = files[page]
    add(re.findall(r"<script[^>]+src=[\"']([^\"']+)", html, re.I), page)
    add(re.findall(r"<link[^>]+href=[\"']([^\"']+\.m?js[^\"']*)", html, re.I), page)
    with ThreadPoolExecutor(6) as pool:
        while queue and time.time() < end and total < MAX_TOTAL:
            batch, queue[:] = queue[:], []

            def read(url):
                try:
                    code, _, data = fetch("GET", url)
                    return url, data.decode("utf-8", "replace") if code == 200 else ""
                except OSError:
                    return url, ""
            for url, text in pool.map(read, batch):
                # Many sites answer the home page for a file that does not exist.
                if not text or text.lstrip()[:1] == "<":
                    continue
                files[url] = text
                total += len(text)
                chunks = re.findall(r"[\"'`]((?:\.{0,2}/)?[\w@./-]+\.m?js)[\"'`]", text)
                add(chunks, url)
                add([x for x in chunks if x.startswith("assets/")], page)
    return page, files


def claims(token_body):
    try:
        data = json.loads(base64.urlsafe_b64decode(token_body + "=" * (-len(token_body) % 4)))
        return data if isinstance(data, dict) else {}
    except (ValueError, UnicodeDecodeError):
        return {}


def placeholder(value):
    tail = value[-20:]
    return len(set(tail)) < 6 or re.search(r"x{5}|example|your[_-]|sua[_-]chave|0{8}|1234567890", value, re.I)


def secrets(files):
    """Kind of key and file where it is, never the value."""
    found = {}
    for url, text in files.items():
        for kind, label, pattern in SECRETS:
            if any(not placeholder(m.group(0)) for m in re.finditer(pattern, text)):
                found.setdefault(kind, (label, url))
        if any(claims(m.group(1)).get("role") == "service_role" for m in JWT.finditer(text)):
            found.setdefault("supabase", (SECRETS[0][1], url))
    return [finding("segredos", "chave-" + kind, "critical", "Chave secreta no código do site: " + label,
                    "O valor não foi guardado. Troque a chave: apagar do código não basta.", url.split("?")[0])
            for kind, (label, url) in found.items()]


def check_secrets(target, root, fetch=http):
    page, files = collect(target, fetch)
    (root / CODE_FILE).write_text(json.dumps([page, files], ensure_ascii=False))
    found = secrets(files)
    return "ok", found, json.dumps({"arquivos_lidos": len(files), "chaves_secretas": len(found),
                                   "limite": "Só os arquivos do próprio endereço, sem login."}, ensure_ascii=False)


def backends(files):
    """Supabase and Firebase projects named in the code, with their public keys."""
    text = "\n".join(files.values())
    supabase, firebase = {}, {}
    keys = {}
    for match in JWT.finditer(text):
        data = claims(match.group(1))
        if data.get("role") == "anon" and re.fullmatch(r"[a-z0-9]{20}", str(data.get("ref"))):
            keys[data["ref"]] = match.group(0)
    publishable = re.search(r"\bsb_publishable_[A-Za-z0-9_-]{20,}", text)
    for ref in dict.fromkeys(re.findall(r"https://([a-z0-9]{20})\.supabase\.co\b", text)):
        key = keys.get(ref) or (publishable and publishable.group(0))
        if key:
            supabase[ref] = key
    for match in re.finditer(r"AIza[A-Za-z0-9_-]{35}", text):
        near = text[max(0, match.start() - 700):match.end() + 700]
        get = lambda name, value: (re.search(name + r"[\"']?\s*:\s*[\"'](" + value + r")[\"']", near) or [None, ""])[1]
        project = get("projectId", r"[a-z0-9-]{4,40}")
        if project:
            firebase[project] = {"key": match.group(0), "bucket": get("storageBucket", r"[a-z0-9.-]{4,120}"),
                                 "database": get("databaseURL", r"https://[a-z0-9-]+(?:\.firebaseio\.com|\.[a-z0-9-]+\.firebasedatabase\.app)/?")}
    return supabase, firebase, text


def unique(values):
    """Names that sound like people or money first, because the list is cut."""
    return sorted(dict.fromkeys(values), key=lambda x: not SENSITIVE.search(x))[:MAX_NAMES]


def amount(n):
    return "1 registro" if n == 1 else f"{n:,}".replace(",", ".") + " registros"


def opened(rule, kind, name, count, page):
    high = bool(SENSITIVE.search(name))
    size = " (" + (amount(count) if count else "com registros") + ")"
    return finding("dados-abertos", rule + "-" + name, "high" if high else "medium",
                   "Qualquer pessoa pode ver " + kind + " " + name + size,
                   "Respondeu sem login. Só a quantidade foi consultada, nenhum conteúdo foi lido."
                   + ("" if high else " Pode ser normal, como um catálogo público."), page)


def test_supabase(ref, key, text, page, fetch):
    base, found, failed = "https://" + ref + ".supabase.co", [], 0
    buckets = unique(re.findall(r"\.storage\s*\.from\(\s*[\"'`]([\w-]{1,63})[\"'`]", text))
    tables = unique(re.findall(r"(?<!storage)\.from\(\s*[\"'`]([A-Za-z_]\w{0,62})[\"'`]\s*\)", text))
    for table in tables:
        try:
            # HEAD: the server answers how many rows exist, without sending any.
            status, headers, _ = fetch("HEAD", base + "/rest/v1/" + quote(table) + "?select=*",
                                       {"apikey": key, "Prefer": "count=exact", "Range": "0-0"})
        except OSError:
            failed += 1
            continue
        total = re.search(r"/(\d+)$", headers.get("Content-Range") or "") if status in (200, 206) else None
        if total and int(total.group(1)):
            found.append(opened("supabase-tabela", "a tabela", table, int(total.group(1)), page))
        failed += status >= 500 or status == 429
    for bucket in buckets:
        try:
            status, _, body = fetch("POST", base + "/storage/v1/object/list/" + quote(bucket),
                                    {"apikey": key, "Content-Type": "application/json"}, b'{"prefix":"","limit":1}', 20000)
            if status == 200 and json.loads(body or b"[]"):
                found.append(opened("supabase-arquivos", "a lista de arquivos", bucket, 0, page))
        except (OSError, ValueError):
            failed += 1
    return found, len(tables) + len(buckets), failed


def test_firebase(project, config, text, page, fetch):
    found, failed, tested = [], 0, 0
    # Minified code loses the function name; what is left is a short call with a text as second argument.
    names = re.findall(r"\.?collection\(\s*(?:[\w$.]+\s*,\s*)?[\"'`]([A-Za-z_][\w-]{1,40})[\"'`]", text)
    if "firestore" in text.lower():
        names += [x for x in re.findall(r"\b[\w$]{1,3}\([\w$]{1,3},[\"'`]([A-Za-z_][\w-]{2,40})[\"'`]\)", text) if SENSITIVE.search(x)]
    query = lambda name: json.dumps({"structuredAggregationQuery": {
        "structuredQuery": {"from": [{"collectionId": name}]}, "aggregations": [{"alias": "n", "count": {"upTo": "10000"}}]}}).encode()
    for name in unique(names):
        tested += 1
        try:
            status, _, body = fetch("POST", "https://firestore.googleapis.com/v1/projects/" + project +
                                    "/databases/(default)/documents:runAggregationQuery?key=" + config["key"],
                                    {"Content-Type": "application/json"}, query(name), 20000)
            count = int(json.loads(body)[0]["result"]["aggregateFields"]["n"]["integerValue"]) if status == 200 else 0
        except (OSError, ValueError, KeyError, IndexError, TypeError):
            failed += 1
            continue
        if count:
            found.append(opened("firebase-colecao", "a coleção", name, count, page))
    if config["database"]:
        paths = [""] + unique(re.findall(r"\bref\(\s*(?:[\w$.]+\s*,\s*)?[\"'`]/?([A-Za-z_][\w-]{1,40})", text))
        for path in paths:
            tested += 1
            try:
                # shallow: only the names of the first level.
                status, _, body = fetch("GET", config["database"].rstrip("/") + "/" + path + ".json?shallow=true", None, None, 200000)
            except OSError:
                failed += 1
                continue
            if status == 200 and body.strip() not in (b"", b"null"):
                name = path or "inteiro"
                found.append(finding("dados-abertos", "firebase-banco-" + name, "high", "Qualquer pessoa pode ver o banco do Firebase"
                                     + (": " + path if path else " inteiro"), "Respondeu sem login. Nenhum conteúdo foi lido.", page))
                if not path:
                    break
    if config["bucket"]:
        tested += 1
        try:
            status, _, body = fetch("GET", "https://firebasestorage.googleapis.com/v0/b/" + config["bucket"] + "/o?maxResults=1", None, None, 20000)
            if status == 200 and json.loads(body).get("items"):
                found.append(opened("firebase-arquivos", "a lista de arquivos", "do Firebase", 0, page))
        except (OSError, ValueError, AttributeError):
            failed += 1
    return found, tested, failed


def test_cloud(text, page, fetch):
    """Lists of files open in Amazon, Google, Azure and DigitalOcean, for storage addresses named in the code."""
    places = {}
    for name in re.findall(r"https://([a-z0-9][a-z0-9.-]{2,62}\.(?:s3[a-z0-9.-]*\.amazonaws\.com|[a-z0-9]+\.digitaloceanspaces\.com))", text):
        places["https://" + name + "/?list-type=2&max-keys=1"] = name.split(".")[0]
    for region, name in re.findall(r"https://(s3[a-z0-9.-]*\.amazonaws\.com|storage\.googleapis\.com)/([a-z0-9][a-z0-9._-]{2,62})\b", text):
        places["https://" + region + "/" + name + "?max-keys=1"] = name
    for account, name in re.findall(r"https://([a-z0-9]{3,24})\.blob\.core\.windows\.net/([a-z0-9-]{3,63})\b", text):
        places["https://" + account + ".blob.core.windows.net/" + name + "?restype=container&comp=list&maxresults=1"] = name
    found, failed = [], 0
    for url, name in list(places.items())[:10]:
        try:
            status, _, body = fetch("GET", url, None, None, 20000)
        except OSError:
            failed += 1
            continue
        if status == 200 and re.search(rb"<(?:Key|Name)>[^<]", body) and re.search(rb"<(?:ListBucketResult|EnumerationResults)", body):
            found.append(opened("nuvem-arquivos", "a lista de arquivos", name, 0, page))
    return found, min(len(places), 10), failed


def snake(name):
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(name))


def inspect(data):
    """Names of the filled personal fields and how many records have them. Values are looked at here and dropped."""
    secret, personal, records = set(), set(), 0
    stack = [data]
    while stack:
        item = stack.pop()
        if isinstance(item, list):
            rows = [x for x in item[:200] if isinstance(x, dict)]
            for row in rows:
                hit = False
                for key, value in row.items():
                    if not isinstance(value, (str, int)) or isinstance(value, bool) or len(str(value)) < 4:
                        continue
                    if SECRET_FIELD.search(snake(key)):
                        secret.add(str(key)[:40])
                        hit = True
                    elif PERSONAL_FIELD.search(snake(key)):
                        personal.add(str(key)[:40])
                        hit = True
                records += hit
            stack.extend(rows)
        elif isinstance(item, dict):
            stack.extend(x for x in item.values() if isinstance(x, (list, dict)))
    return sorted(secret), sorted(personal), records


def parse(body, limit):
    """JSON of the answer. A cut answer is usually a long list: its first records are enough."""
    text = body.decode("utf-8", "replace")
    try:
        return json.loads(text)
    except ValueError:
        if len(body) < limit:
            raise
    rows, place, decoder = [], text.index("[{") + 1, json.JSONDecoder()
    while len(rows) < 200:
        try:
            row, place = decoder.raw_decode(text, place)
        except ValueError:
            break
        rows.append(row)
        if text[place:place + 1] != ",":
            break
        place += 1
        while text[place:place + 1].isspace():
            place += 1
    return rows


def routes(text):
    """Same-address routes the code calls with GET. Incomplete addresses and actions are left out."""
    result = []
    for match in re.finditer(r"([\"'`])(/(?:[\w-]+/)*?(?:api|rest|v\d)(?:/[\w.-]+)+/?|/api(?:/[\w.-]+)+/?)(?:\?[^\"'`]*)?(\1|\$\{)", text):
        path, closing = match.group(2), match.group(3)
        after = text[match.end():match.end() + 90]
        if closing == "${" or len(path) > 120 or ACTION.search(path) or re.search(r"\.(?:js|css|png|svg|json|html)$", path):
            continue
        if re.search(r"method[\"']?\s*:\s*[\"'`](?:POST|PUT|PATCH|DELETE)", after.split("fetch(")[0], re.I):
            continue
        if re.search(r"\.(?:post|put|patch|delete)\(\s*$", text[max(0, match.start() - 12):match.start()], re.I):
            continue
        # "/api/users/" + id: the rest of the address is unknown.
        if path.endswith("/") and re.match(r"\s*(?:\+|\.concat\()", after):
            continue
        result.append(path)
    return unique(result)[:MAX_ROUTES]


def test_routes(page, text, fetch, end):
    parts, found, tested, failed = urlsplit(page), [], 0, 0
    origin = parts.scheme + "://" + parts.netloc
    # The same address written in full counts as a route of the site.
    for path in routes(text.replace(origin + "/", "/")):
        if time.time() > end:
            return found, tested, failed + 1
        tested += 1
        try:
            status, headers, body = fetch("GET", origin + path, {"Accept": "application/json"}, None, MAX_ANSWER)
        except OSError:
            failed += 1
            continue
        time.sleep(0.2)
        if status != 200 or "json" not in (headers.get("Content-Type") or "").lower():
            continue
        try:
            secret, personal, records = inspect(parse(body, MAX_ANSWER))
        except (ValueError, RecursionError):
            continue
        # One record may be the company's own contact; two or more look like a list of people.
        if secret or personal and records > 1:
            fields = ", ".join((secret + personal)[:8])
            found.append(finding("dados-abertos", "rota-" + path, "high", "Dados pessoais sem login em " + path,
                                 "Campos: " + fields + ". " + amount(records) + " na resposta. Nenhum valor foi guardado.", origin + path))
    for name in SECRET_FILES:
        tested += 1
        try:
            status, _, body = fetch("GET", origin + "/" + name, None, None, 20000)
        except OSError:
            failed += 1
            continue
        if status == 200 and body.lstrip()[:1] != b"<" and re.search(rb"(?m)^\s*(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=\s*\S", body):
            found.append(finding("dados-abertos", "arquivo" + name, "critical", "Arquivo de senhas aberto: " + name,
                                 "O conteúdo não foi guardado. Tire o arquivo do ar e troque tudo o que estava nele.", origin + "/" + name))
    return found, tested, failed


def check_open_data(target, root, owned, fetch=http, seconds=90):
    end, path = time.time() + seconds, root / CODE_FILE
    page, files = json.loads(path.read_text()) if path.exists() else collect(target, fetch)
    supabase, firebase, text = backends(files)
    found, tested, failed = test_routes(page, text, fetch, end)
    skipped = 0
    for test, projects in ((test_supabase, supabase), (test_firebase, firebase)):
        for name, config in list(projects.items())[:3]:
            # The code may use a supplier's database: only the customer can say that this one is theirs.
            if not owned:
                skipped += 1
                continue
            extra = test(name, config, text, page, fetch)
            found, tested, failed = found + extra[0], tested + extra[1], failed + extra[2]
    if owned:
        extra = test_cloud(text, page, fetch)
        found, tested, failed = found + extra[0], tested + extra[1], failed + extra[2]
    notes = {"supabase": len(supabase), "firebase": len(firebase), "enderecos_testados": tested, "sem_resposta": failed}
    if skipped:
        notes["pulado"] = "O site usa Supabase ou Firebase, mas faltou confirmar que o banco é do responsável."
    notes["limite"] = "Só o que aparece no código do site. Não testa se um cliente com login vê dados de outro."
    status = "error" if tested and failed >= tested else "warning" if failed or skipped else "ok"
    return status, found[:60], json.dumps(notes, ensure_ascii=False)
