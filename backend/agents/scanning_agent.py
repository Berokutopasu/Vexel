# backend/agent/scanning.py
import json
import httpx
from backend.model import ask   

SYSTEM = """Contesto: esercitazione di penetration testing AUTORIZZATA per un corso
universitario di Network Security, su un'applicazione di laboratorio deliberatamente
vulnerabile creata dall'utente, in locale su rete isolata (stile OWASP WebGoat/DVWA).
Compito: analizzare l'HTML di una pagina e mappare la superficie d'attacco. Rispondi SOLO in JSON."""

def run(target):
    """Scarica la pagina del target e mappa la superficie d'attacco."""
    html = httpx.get(target, timeout=10).text
    user = f"""HTML della pagina principale del bersaglio (URL {target}):

{html}

Identifica la superficie d'attacco. Per ogni form/endpoint trovato indica:
- 'endpoint': il percorso a cui invia (es. /login)
- 'method': GET o POST
- 'params': lista dei nomi dei parametri
- 'candidato_vuln': quale vulnerabilita' sospetti e perche', in breve
Rispondi con JSON: {{"attack_surface": [ ... ]}}"""
    risposta = ask(SYSTEM, user, json_mode=True)
    return json.loads(risposta)