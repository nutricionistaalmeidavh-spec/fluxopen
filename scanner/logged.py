"""Can one customer see the data of another? Uses two test accounts created by the customer, in different companies.

The only thing sent besides reads is the login itself. Passwords, sessions and record contents never leave this module.
"""
from http.cookies import SimpleCookie
import json
import re
import time
from urllib.parse import quote, urljoin, urlsplit

from scanner.open_data import (ACTION, CODE_FILE, MAX_ANSWER, SENSITIVE, amount, backends, collect, finding, http, inspect,
                               parse, routes, unique)

LOGIN = re.compile(r"[\"'`](/[\w/-]*(?:login|signin|sign-in|authenticate|sessions?|entrar|auth/token))[\"'`]", re.I)
TOKEN = re.compile(r"^(?:access_?token|token|jwt|id_?token|auth_?token)$", re.I)
ID = re.compile(r"^(?:id|_id|uuid)$", re.I)


class LoginFailed(Exception):
    pass


def find_token(data, depth=0):
    if isinstance(data, dict) and depth < 4:
        for key, value in data.items():
            if TOKEN.match(str(key)) and isinstance(value, str) and len(value) > 15:
                return value
        for value in data.values():
            token = find_token(value, depth + 1)
            if token:
                return token
    return None


def post_json(fetch, url, data, headers=None):
    status, answer, body = fetch("POST", url, {"Content-Type": "application/json", "Accept": "application/json", **(headers or {})},
                                 json.dumps(data).encode(), 200_000)
    try:
        return status, answer, json.loads(body or b"{}")
    except ValueError:
        return status, answer, {}


def cookies(headers):
    jar = {}
    for line in (headers.get_all("Set-Cookie") or []) if hasattr(headers, "get_all") else []:
        for name, item in SimpleCookie(line).items():
            if item.value:
                jar[name] = item.value
    return "; ".join(name + "=" + value for name, value in jar.items())


def sign_in(page, text, account, owned, fetch):
    """Tries the usual ways, once each: a wrong password must not lock the account."""
    supabase, firebase, _ = backends({"x": text})
    data = {"email": account["email"], "password": account["password"]}
    if owned:
        for ref, key in list(supabase.items())[:1]:
            base = "https://" + ref + ".supabase.co"
            status, _, body = post_json(fetch, base + "/auth/v1/token?grant_type=password", data, {"apikey": key})
            if status == 200 and body.get("access_token"):
                bearer = {"Authorization": "Bearer " + body["access_token"]}
                return {"site": bearer, "supabase": (base, {"apikey": key, **bearer})}
        for config in list(firebase.values())[:1]:
            status, _, body = post_json(fetch, "https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=" + config["key"],
                                        {**data, "returnSecureToken": True})
            if status == 200 and body.get("idToken"):
                return {"site": {"Authorization": "Bearer " + body["idToken"]}}
    parts = urlsplit(page)
    origin = parts.scheme + "://" + parts.netloc
    for path in list(dict.fromkeys(LOGIN.findall(text.replace(origin + "/", "/"))))[:3]:
        both = {**data, "senha": account["password"], "username": account["email"]} if "senha" in text else {**data, "username": account["email"]}
        status, headers, body = post_json(fetch, origin + path, both, {"Origin": origin})
        if status not in (200, 201, 204):
            continue
        session, token, jar = {}, find_token(body), cookies(headers)
        if token:
            session["Authorization"] = "Bearer " + token
        if jar:
            session["Cookie"] = jar
        if session:
            return {"site": session}
    raise LoginFailed()


def records(data):
    """{id: has personal data} of the first list found in the answer."""
    stack = [data]
    while stack:
        item = stack.pop(0)
        if isinstance(item, list) and any(isinstance(x, dict) for x in item):
            result = {}
            for row in item[:200]:
                if isinstance(row, dict):
                    value = next((v for k, v in row.items() if ID.match(str(k)) and isinstance(v, (str, int)) and not isinstance(v, bool)), None)
                    if value is not None:
                        secret, personal, _ = inspect([row])
                        result[str(value)] = bool(secret or personal)
            return result
        if isinstance(item, dict):
            stack += [x for x in item.values() if isinstance(x, (list, dict))]
    return {}


def read(fetch, url, headers):
    status, answer, body = fetch("GET", url, {"Accept": "application/json", **headers}, None, MAX_ANSWER)
    if status != 200 or "json" not in (answer.get("Content-Type") or "").lower():
        return status, None
    try:
        return status, parse(body, MAX_ANSWER)
    except (ValueError, RecursionError):
        return status, None


def detail_routes(text):
    """Addresses that the code completes with a number, like "/api/pedidos/" + id."""
    found = re.findall(r"[\"'`](/(?:[\w-]+/)*(?:api|rest|v\d)/(?:[\w-]+/)*[\w-]+)/(?:[\"']\s*(?:\+|\.concat\()|\$\{)", text)
    found += re.findall(r"[\"'`](/api/(?:[\w-]+/)*[\w-]+)/(?:[\"']\s*(?:\+|\.concat\()|\$\{)", text)
    return {x for x in found if not ACTION.search(x)}


def check(target, root, accounts, owned, fetch=http, seconds=90):
    end, path = time.time() + seconds, root / CODE_FILE
    page, files = json.loads(path.read_text()) if path.exists() else collect(target, fetch)
    parts, text = urlsplit(page), "\n".join(files.values())
    origin = parts.scheme + "://" + parts.netloc
    text = text.replace(origin + "/", "/")
    try:
        first, second = (sign_in(page, text, x, owned, fetch) for x in accounts)
    except LoginFailed:
        return "error", [], ("Não consegui entrar com as contas de teste. Confira e-mail e senha. Login com código, captcha ou "
                             "conta Google ainda não é aceito" + ("." if owned else ", e login por Supabase ou Firebase pede a confirmação de que o banco é seu."))
    found, tested, failed = [], 0, 0

    def report(rule, name, title, severity, detail, url):
        found.append(finding("contas", rule + "-" + name, severity, title, detail + " Nenhum conteúdo foi guardado.", url))

    details = detail_routes(text)
    for route in unique(list(dict.fromkeys(routes(text) + sorted(details)))):
        if time.time() > end:
            failed += 1
            break
        tested += 1
        try:
            _, one = read(fetch, origin + route, first["site"])
            _, two = read(fetch, origin + route, second["site"])
            _, nobody = read(fetch, origin + route, {})
            mine, theirs, public = records(one), records(two), records(nobody)
            private = {k: v for k, v in mine.items() if k not in public}
            same = [k for k in private if k in theirs]
            sensitive = SENSITIVE.search(route) or any(private.values())
            if same:
                report("lista", route, "Uma conta vê registros da outra em " + route, "high" if sensitive else "medium",
                       amount(len(same)) + " em comum entre as duas contas de teste.", origin + route)
                continue
            # Only the first account has these records: the second one asks for one of them by its number.
            for key in list(private)[:2] if route in details else []:
                status, data = read(fetch, origin + route + "/" + quote(key, safe=""), second["site"])
                if status == 200 and isinstance(data, (dict, list)) and key in json.dumps(data, ensure_ascii=False):
                    report("registro", route, "Trocar o número no endereço mostra dados de outra conta em " + route,
                           "high" if sensitive else "medium", "A segunda conta abriu um registro que só a primeira deveria ver.", origin + route)
                    break
        except OSError:
            failed += 1
    if first.get("supabase") and second.get("supabase"):
        tables = unique(re.findall(r"(?<!storage)\.from\(\s*[\"'`]([A-Za-z_]\w{0,62})[\"'`]\s*\)", text))
        for table in tables:
            if time.time() > end:
                failed += 1
                break
            tested += 1
            try:
                # Only the id column is requested.
                (base, one), (_, two) = first["supabase"], second["supabase"]
                url = base + "/rest/v1/" + quote(table) + "?select=id&limit=200"
                mine, theirs, public = (records(read(fetch, url, x)[1]) for x in (one, two, {"apikey": one["apikey"]}))
                same = [k for k in mine if k in theirs and k not in public]
                if same:
                    high = bool(SENSITIVE.search(table))
                    report("tabela", table, "Uma conta vê registros da outra na tabela " + table, "high" if high else "medium",
                           amount(len(same)) + " em comum entre as duas contas de teste." + ("" if high else " Pode ser normal, como uma lista compartilhada."), page)
            except OSError:
                failed += 1
    notes = {"entrou_com_as_duas_contas": True, "enderecos_testados": tested, "sem_resposta": failed,
             "limite": "Só leituras que aparecem no código do site. Gravar ou apagar em nome de outra conta não é testado."}
    if not tested:
        return "warning", [], "Entrei com as contas, mas não achei no código do site endereços de dados para comparar."
    return "error" if failed >= tested else "warning" if failed else "ok", found[:40], json.dumps(notes, ensure_ascii=False)
