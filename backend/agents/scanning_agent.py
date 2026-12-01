# backend/agents/scanning_agent.py
import json, shutil, subprocess
from urllib.parse import urlparse
import httpx
from bs4 import BeautifulSoup, Comment
from backend.model import ask

SYSTEM = """Context: AUTHORIZED penetration testing exercise (teaching lab). You are the
SCANNING/ENUMERATION agent. You receive nmap results (ports, services, versions) and, for web
services, the elements of the page. Produce a structured map of the attack surface.
Reply ONLY in JSON, in English."""

BACKEND_PORT = 8000   # Vexel's own port: we do NOT scan it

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
    """Web service enumeration (L05): forms, fields, resources, comments."""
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

def run(target):
    host = urlparse(target).hostname or target
    nmap_out = _nmap(host)
    web = _web_surface(target)
    user = f"""nmap results (network scanning):
{nmap_out}

Web service enumeration ({target}):
{json.dumps(web, ensure_ascii=False, indent=2)}

Produce the attack-surface map. For each entry, where possible:
'porta', 'servizio', 'versione', 'endpoint', 'method', 'params', 'candidato_vuln'.
Flag outdated services/versions, suspicious resources, uploads and hidden fields.
Reply with JSON: {{"attack_surface": [ ... ]}}"""
    return json.loads(ask(SYSTEM, user, json_mode=True))
