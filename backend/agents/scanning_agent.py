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
really calls). Produce a single structured map of the attack surface.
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

def _js_surface(target, username=None, password=None, scope=None, max_lezioni=60):
    base = target.rstrip("/")
    host = urlparse(base).hostname
    xhr = []
    def on_request(req):
        if req.resource_type in ("xhr", "fetch") and urlparse(req.url).hostname == host:
            u = urlparse(req.url)
            params = sorted(set(list(parse_qs(u.query).keys()) + _body_keys(req.post_data)))
            xhr.append({"endpoint": u.path, "method": req.method, "params": params})

    forms_tot = []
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
    for v in forms_tot + [dict(x, fonte="xhr") for x in xhr]:
        if not v.get("endpoint"):
            continue
        if not _attaccabile(v["endpoint"]):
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
    surface["session"] = {"cookie": js.get("cookie", "")}   # non passato al reasoning
    return surface
