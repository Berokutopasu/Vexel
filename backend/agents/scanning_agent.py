# backend/agents/scanning_agent.py
import os, json, re, shutil, subprocess
from urllib.parse import urlparse, urljoin, parse_qs
import httpx
from bs4 import BeautifulSoup, Comment
from playwright.sync_api import sync_playwright
from backend.model import ask

SYSTEM = """Context: AUTHORIZED penetration testing exercise (teaching lab). You are the
SCANNING/ENUMERATION agent. You receive nmap results (ports, services, versions) and, for web
services, the page elements from TWO sensors: a static one (BeautifulSoup) and a dynamic one
(a headless browser that executes the JavaScript and reveals the XHR/fetch endpoints the app
really calls, and also parses the JS source to recover endpoints the app can call but did not
trigger during the crawl). Produce a single structured map of the attack surface.
Reply ONLY in JSON, in English."""

BACKEND_PORT = 8000   # Vexel's own port: we do NOT scan it

# --- Credenziali e scope dei soli lab locali didattici -----------------------
# NON sono segreti: WebGoat gira in locale ed e' un bersaglio-palestra usa-e-getta.
# I segreti veri (chiavi Groq) restano nel .env non committato.
# 'scope': come in un pentest reale, restringe l'enumerazione alle aree d'interesse.
LAB_TARGETS = [
    {"match": "/webgoat", "user_env": "WEBGOAT_USER", "pass_env": "WEBGOAT_PASS",
     "scope": ["SqlInjection.lesson", "OpenRedirect.lesson", "SSRF.lesson"]},
]

def _credenziali(target):
    t = (target or "").lower()
    for c in LAB_TARGETS:
        if c["match"] in t:
            return os.getenv(c["user_env"]), os.getenv(c["pass_env"]), c.get("scope")
    return None, None, None

def _nmap(host):
    """Network scanning (L04): ports/services/versions, excluding the backend itself."""
    if not shutil.which("nmap"):
        return "nmap not available on this system"
    args = ["nmap", "-sV", "-Pn", "-T4", "--version-light",
            "--exclude-ports", str(BACKEND_PORT), host]
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=120)
        return out.stdout
    except subprocess.TimeoutExpired:
        return "nmap: timeout"
    except Exception as e:
        return f"nmap error: {e}"

def _web_surface(url):
    """Static web enumeration (L05): forms, fields, resources, comments (BeautifulSoup)."""
    try:
        html = httpx.get(url, timeout=10).text
    except Exception as e:
        return {"error": str(e)}
    soup = BeautifulSoup(html, "html.parser")
    forms = [{"action": f.get("action"), "method": (f.get("method") or "GET").upper(),
              "fields": [{"name": i.get("name"), "type": i.get("type", "text")}
                         for i in f.find_all(["input", "textarea", "select"])]}
             for f in soup.find_all("form")]
    links = [a.get("href") for a in soup.find_all("a") if a.get("href")][:80]
    resources = []
    for tag, attr in [("img","src"),("script","src"),("iframe","src"),("embed","src"),("object","data")]:
        resources += [el.get(attr) for el in soup.find_all(tag) if el.get(attr)]
    html_comments = [str(c).strip() for c in soup.find_all(string=lambda t: isinstance(t, Comment))][:20]
    return {"forms": forms, "links": links, "resources": resources[:80], "html_comments": html_comments}

# --- Sensore dinamico: browser headless (L05, app JS) ------------------------

def _body_keys(pd):
    if not pd:
        return []
    try:
        j = json.loads(pd)
        if isinstance(j, dict):
            return list(j.keys())
    except Exception:
        pass
    try:
        return list(parse_qs(pd).keys())
    except Exception:
        return []

def _login_browser(page, username, password):
    try:
        pwd = page.query_selector("input[type=password]")
        if not pwd:
            return False
        user = page.query_selector("input[type=text], input[type=email], "
                                   "input[name*=user i], input[name*=login i], input[id=u]")
        if user:
            user.fill(username)
        pwd.fill(password)
        pwd.press("Enter")
        page.wait_for_load_state("networkidle", timeout=10000)
        return True
    except Exception:
        return False

def _forms_browser(page, base):
    raw = page.eval_on_selector_all("form", """els => els.map(f => ({
        action: f.getAttribute('action'),
        method: (f.getAttribute('method') || 'POST').toUpperCase(),
        params: Array.from(f.querySelectorAll('input,textarea,select'))
                     .map(i => i.name).filter(n => n)
    }))""")
    out = []
    for f in raw:
        if not f["params"]:
            continue
        action = f["action"] or ""
        endpoint = urlparse(urljoin(base + "/", action)).path if action else None
        out.append({"endpoint": endpoint, "method": f["method"],
                    "params": sorted(set(f["params"])), "fonte": "form"})
    return out

def _forms_html(html, base):
    # estrae i form da un frammento HTML (contenuto di una lezione WebGoat) in modo
    # DETERMINISTICO: niente render/timing, si legge l'HTML autenticato direttamente.
    soup = BeautifulSoup(html, "html.parser")
    out = []
    for f in soup.find_all("form"):
        params = sorted({i.get("name") for i in f.find_all(["input", "textarea", "select"])
                         if i.get("name")})
        if not params:
            continue
        action = f.get("action") or ""
        endpoint = urlparse(urljoin(base + "/", action)).path if action else None
        out.append({"endpoint": endpoint, "method": (f.get("method") or "POST").upper(),
                    "params": params, "fonte": "form"})
    return out

# endpoint difensivi / di quiz: NON sono bersagli d'attacco (si "completano" dimostrando
# la mitigazione o rispondendo a un quiz), quindi li escludiamo dalla superficie.
_NON_ATTACCABILI = ("mitigation", "quiz", "fix", "secure", "/safe")
def _attaccabile(endpoint):
    e = (endpoint or "").lower()
    return not any(x in e for x in _NON_ATTACCABILI)

# Scarta solo endpoint INERTI: nessun parametro E nessun id nel path, ed e' un
# asset statico oppure la root/base dell'app. Conservativo per non perdere brecce:
# qualunque parametro o <id> nel path salva l'endpoint (lo attaccheremo comunque).
_STATICHE = (".html", ".htm", ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg",
             ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot")
def _inerte(endpoint, params, base_path=""):
    ep = (endpoint or "").strip()
    if params or "<id>" in ep:
        return False
    low = ep.lower().split("?")[0]
    if low.endswith(_STATICHE):
        return True
    bp = (base_path or "").rstrip("/")
    if ep in ("", "/") or ep.rstrip("/") == bp:
        return True
    return False

def _interagisci(page):
    # compila i campi e scatena le chiamate: riempie input, clicca bottoni/submit
    try:
        for inp in page.query_selector_all(
                "input[type=text], input[type=search], input[type=email], "
                "input:not([type]), textarea"):
            try: inp.fill("test")
            except Exception: pass
        for btn in page.query_selector_all(
                "button, input[type=submit], input[type=button]"):
            try:
                btn.click(timeout=1500)
                page.wait_for_timeout(400)
            except Exception:
                pass
    except Exception:
        pass

# --- Estrazione endpoint dal SORGENTE JS (inline + .js linkati) ---------------
# Legge il testo degli script e ricava le URL delle chiamate fetch/XHR/axios,
# ricostruendo le concatenazioni ('/api/users/'+id -> /api/users/<id>). E' una
# tecnica generale (nessun path cablato) e scopre endpoint che il crawler non
# arriva a innescare: p.es. rotte raggiungibili solo dopo il login o l'apertura
# di un dettaglio. NON tenta alcun login credenziale su bersagli arbitrari.
_STR = r"`[^`]*`|'[^']*'|\"[^\"]*\""
_FETCH = re.compile(r"fetch\(\s*(" + _STR + r"|[^,){]+?)\s*(?:,\s*\{(.*?)\})?\s*\)", re.S)
_XHR   = re.compile(r"\.open\(\s*['\"]([A-Za-z]+)['\"]\s*,\s*(" + _STR + r"|[^,)]+?)\s*[,)]", re.S)
_AXIOS = re.compile(r"axios\.(get|post|put|delete|patch)\(\s*(" + _STR + r"|[^,){]+?)\s*[,)]", re.S)

def _path_da_expr(expr):
    expr = (expr or "").strip()
    if not expr:
        return None
    if expr[0] == "`":
        s = re.sub(r"\$\{[^}]*\}", "<id>", expr.strip("`"))
    else:
        s = ""
        for part in re.split(r"(" + _STR + r")", expr):
            part = (part or "").strip()
            if not part:
                continue
            if part[:1] in ("'", '"', "`"):
                s += part[1:-1]
            elif re.search(r"[A-Za-z0-9_$.\[\]]", part.replace("+", "").strip()):
                s += "<id>"
    s = s.split("#")[0]
    path = s.split("?")[0]
    if not path.startswith("/"):
        return None
    return path, sorted(set(re.findall(r"[?&]([A-Za-z0-9_]+)=", s)))

def _endpoint_dal_js(html, base, page=None):
    soup = BeautifulSoup(html, "html.parser")
    blobs = [s.get_text() for s in soup.find_all("script") if not s.get("src")]
    if page is not None:
        host = urlparse(base).hostname
        for s in soup.find_all("script", src=True):
            u = urljoin(base + "/", s.get("src"))
            if urlparse(u).hostname != host:
                continue
            try:
                r = page.request.get(u)
                if r.ok:
                    blobs.append(r.text())
            except Exception:
                pass
    blob = "\n".join(b for b in blobs if b)
    out = []
    def _add(pp, method):
        if not pp:
            return
        path, qp = pp
        out.append({"endpoint": path, "method": (method or "GET").upper(),
                    "params": qp, "fonte": "js"})
    for arg, opts in _FETCH.findall(blob):
        m = re.search(r"method\s*:\s*['\"]([A-Za-z]+)['\"]", opts or "")
        _add(_path_da_expr(arg), m.group(1) if m else "GET")
    for method, arg in _XHR.findall(blob):
        _add(_path_da_expr(arg), method)
    for method, arg in _AXIOS.findall(blob):
        _add(_path_da_expr(arg), method)
    return out


def _js_surface(target, username=None, password=None, scope=None, max_lezioni=60):
    base = target.rstrip("/")
    host = urlparse(base).hostname
    base_path = urlparse(base).path
    xhr = []
    def on_request(req):
        if req.resource_type in ("xhr", "fetch") and urlparse(req.url).hostname == host:
            u = urlparse(req.url)
            params = sorted(set(list(parse_qs(u.query).keys()) + _body_keys(req.post_data)))
            xhr.append({"endpoint": u.path, "method": req.method, "params": params})

    forms_tot = []
    js_static = []
    cookie_header = ""
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context()
            page = context.new_page()
            page.on("request", on_request)

            page.goto(base, wait_until="networkidle", timeout=20000)
            if username and password:
                _login_browser(page, username, password)
                page.goto(base, wait_until="networkidle", timeout=20000)

            forms_tot += _forms_browser(page, base)
            _interagisci(page)
            try:
                js_static += _endpoint_dal_js(page.content(), base, page)
            except Exception:
                pass

            # pass WebGoat (solo se e' WebGoat): per ogni lezione in scope scarico il
            # frammento HTML autenticato ed estraggo i form. Deterministico: niente
            # hash-navigation ne' attese di rendering. page.request condivide i cookie.
            menu = ""
            try:
                resp = page.request.get(base + "/service/lessonmenu.mvc")
                if resp.ok:
                    menu = resp.text()
            except Exception:
                menu = ""
            if menu:
                lezioni = sorted(set(re.findall(r'[A-Za-z0-9_]+\.lesson', menu)))
                if scope:
                    lezioni = [l for l in lezioni if l in scope]
                for nome in lezioni[:max_lezioni]:
                    try:
                        r = page.request.get(base + "/" + nome + ".lesson")
                        if r.ok:
                            forms_tot += _forms_html(r.text(), base)
                    except Exception:
                        continue

            cks = [c for c in context.cookies() if (c["domain"] or "").lstrip(".") == host]
            cookie_header = "; ".join(f"{c['name']}={c['value']}" for c in cks if c["value"])
            browser.close()
    except Exception as e:
        return {"attack_surface": [], "cookie": "", "errore": f"js sensor: {e}"}

    # fondi form + XHR in una superficie piatta deduplicata per (metodo, endpoint),
    # escludendo gli endpoint difensivi/quiz.
    superficie = {}
    for v in forms_tot + js_static + [dict(x, fonte="xhr") for x in xhr]:
        if not v.get("endpoint"):
            continue
        if not _attaccabile(v["endpoint"]):
            continue
        if _inerte(v["endpoint"], v.get("params"), base_path):
            continue
        k = (v["method"], v["endpoint"])
        if k not in superficie:
            superficie[k] = {"endpoint": v["endpoint"], "method": v["method"],
                             "params": set(), "fonte": set()}
        superficie[k]["params"].update(v["params"])
        superficie[k]["fonte"].add(v["fonte"])
    attack = sorted(
        [{"endpoint": s["endpoint"], "method": s["method"],
          "params": sorted(s["params"]), "fonte": sorted(s["fonte"])}
         for s in superficie.values()],
        key=lambda s: (s["endpoint"], s["method"]))
    return {"attack_surface": attack, "cookie": cookie_header}

def lezioni_disponibili(target):
    """Elenco delle lezioni del bersaglio (solo WebGoat): login + lettura del menu.
    Vuoto se il target non e' WebGoat (nessun picker da mostrare)."""
    base = target.rstrip("/")
    u_cred, p_cred, _ = _credenziali(target)
    menu = ""
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context()
            page = context.new_page()
            page.goto(base, wait_until="networkidle", timeout=20000)
            if u_cred and p_cred:
                _login_browser(page, u_cred, p_cred)
            try:
                r = page.request.get(base + "/service/lessonmenu.mvc")
                if r.ok:
                    menu = r.text()
            except Exception:
                menu = ""
            browser.close()
    except Exception:
        return []
    return sorted(set(re.findall(r'[A-Za-z0-9_]+\.lesson', menu)))

def run(target, lezione=None):
    host = urlparse(target).hostname or target
    nmap_out = _nmap(host)
    web = _web_surface(target)
    u_cred, p_cred, scope = _credenziali(target)
    if lezione:
        scope = [lezione]   # scope scelto a runtime dall'utente (picker)
    js = _js_surface(target, u_cred, p_cred, scope)

    user = f"""nmap results (network scanning):
{nmap_out}

Static web enumeration (BeautifulSoup) of {target}:
{json.dumps(web, ensure_ascii=False, indent=2)}

Dynamic enumeration (headless browser: executes JS, reveals XHR/fetch endpoints) of {target}:
{json.dumps(js.get('attack_surface', []), ensure_ascii=False, indent=2)}

Produce the attack-surface map. For each entry, where possible:
'porta', 'servizio', 'versione', 'endpoint', 'method', 'params', 'candidato_vuln'.
IMPORTANT: include EVERY endpoint found by the dynamic (browser) sensor, keeping its exact
'endpoint', 'method' and 'params'. Do NOT fabricate endpoints or exploits from version banners:
never emit a standalone entry such as method 'ANY' on '/' for a server-version RCE; include only
endpoints actually observed by the sensors. Flag outdated services/versions, suspicious
resources, uploads and hidden fields.
Reply with JSON: {{"attack_surface": [ ... ]}}"""
    surface = json.loads(ask(SYSTEM, user, json_mode=True))
    if not isinstance(surface, dict):
        surface = {"attack_surface": []}
    # robustezza: a volte il modello restituisce le voci come stringhe anziche' oggetti
    raw = surface.get("attack_surface", [])
    norm = []
    for e in (raw if isinstance(raw, list) else []):
        if isinstance(e, dict):
            norm.append(e)
        elif isinstance(e, str):
            norm.append({"endpoint": e})
    surface["attack_surface"] = norm
    surface["session"] = {"cookie": js.get("cookie", "")}   # non passato al reasoning
    return surface
