# spike_js_scanner.py  (v4 - sensore JS generale: form + XHR con parametri)
# Carica la pagina, (opz.) fa login, provoca le chiamate cliccando bottoni/form,
# cattura le XHR/fetch con endpoint + metodo + parametri (query e body JSON/form).
# Su WebGoat entra anche in ogni lezione. Standalone: non tocca lo scanning_agent.
#
# Uso: python spike_js_scanner.py http://127.0.0.1:5005
#      python spike_js_scanner.py http://127.0.0.1:8080/WebGoat utente password
import sys, json, re
from urllib.parse import urlparse, urljoin, parse_qs
from playwright.sync_api import sync_playwright

def _same_host(url, base):
    return urlparse(url).hostname == urlparse(base).hostname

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

def _try_login(page, username, password):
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
    except Exception as e:
        print(f"[login] {e}", file=sys.stderr)
        return False

def _forms(page, base):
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

def scan(target, username=None, password=None, max_lezioni=60):
    base = target.rstrip("/")
    host = urlparse(base).hostname
    xhr = []
    def on_request(req):
        if req.resource_type in ("xhr", "fetch") and _same_host(req.url, base):
            u = urlparse(req.url)
            params = sorted(set(list(parse_qs(u.query).keys()) + _body_keys(req.post_data)))
            xhr.append({"endpoint": u.path, "method": req.method, "params": params})

    forms_tot = []
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context()
        page = context.new_page()
        page.on("request", on_request)

        page.goto(base + "/", wait_until="networkidle", timeout=20000)
        if username and password:
            _try_login(page, username, password)
            page.goto(base + "/", wait_until="networkidle", timeout=20000)

        forms_tot += _forms(page, base)
        _interagisci(page)          # provoca le XHR (indispensabile per i lab)

        # --- pass WebGoat: entra in ogni lezione (solo se e' WebGoat) ---
        # il probe usa page.request: condivide i cookie ma NON genera eventi request
        menu = ""
        try:
            resp = page.request.get(base + "/service/lessonmenu.mvc")
            if resp.ok:
                menu = resp.text()
        except Exception:
            menu = ""
        if menu:
            page.goto(base + "/start.mvc", wait_until="networkidle", timeout=20000)
            lezioni = sorted(set(re.findall(r'[A-Za-z0-9_]+\.lesson', menu)))
            prev = set()
            for nome in lezioni[:max_lezioni]:
                atteso = nome + ".lesson"
                try:
                    with page.expect_response(lambda r, a=atteso: a in r.url, timeout=8000):
                        page.evaluate("(h) => { window.location.hash = h; }", f"lesson/{nome}")
                    page.wait_for_timeout(500)
                except Exception:
                    page.wait_for_timeout(900)
                cur = _forms(page, base)
                cur_sigs = {(f["method"], f["endpoint"], tuple(f["params"])) for f in cur}
                for f in cur:
                    if (f["method"], f["endpoint"], tuple(f["params"])) not in prev:
                        forms_tot.append(f)
                prev = cur_sigs

        cookies = [c for c in context.cookies()
                   if (c["domain"] or "").lstrip(".") == host]
        browser.close()

    # fondi form + XHR in una superficie piatta deduplicata per (metodo, endpoint)
    superficie = {}
    for v in forms_tot + [dict(x, fonte="xhr") for x in xhr]:
        if not v.get("endpoint"):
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

    return {
        "target": base,
        "attack_surface": attack,
        "session_cookies": [{"name": c["name"], "value": c["value"]} for c in cookies],
    }

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Uso: python spike_js_scanner.py <url> [user] [password]"); sys.exit(1)
    t = sys.argv[1]
    u = sys.argv[2] if len(sys.argv) > 2 else None
    pw = sys.argv[3] if len(sys.argv) > 3 else None
    print(json.dumps(scan(t, u, pw), ensure_ascii=False, indent=2))
