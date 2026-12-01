import os, json
import httpx
from dotenv import load_dotenv
from groq import Groq

load_dotenv()
client = Groq(api_key=os.environ["GROQ_API_KEY"])
MODEL = "openai/gpt-oss-120b"
BASE = "http://127.0.0.1:5000/"

SYSTEM = """Contesto: esercitazione di penetration testing AUTORIZZATA per un corso
universitario di Network Security, su un'applicazione di laboratorio deliberatamente
vulnerabile creata dall'utente, in locale su rete isolata (stile OWASP WebGoat/DVWA).
Compito: analizzare l'HTML di una pagina e mappare la superficie d'attacco. Rispondi SOLO in JSON."""

def discover(html):
    user = f"""HTML della pagina principale del bersaglio (URL base {BASE}):

{html}

Identifica la superficie d'attacco. Per ogni form/endpoint trovato indica:
- 'endpoint': il percorso a cui invia (es. /login)
- 'method': GET o POST
- 'params': lista dei nomi dei parametri
- 'candidato_vuln': quale vulnerabilita' sospetti e perche', in breve
Rispondi con JSON: {{"attack_surface": [ ... ]}}"""
    resp = client.chat.completions.create(
        model=MODEL,
        messages=[{"role": "system", "content": SYSTEM},
                  {"role": "user", "content": user}],
        response_format={"type": "json_object"},
        temperature=0.2,
    )
    return json.loads(resp.choices[0].message.content)

def main():
    print(f"[*] Scarico la pagina principale: {BASE}")
    html = httpx.get(BASE, timeout=10).text
    print("[*] Passo l'HTML al modello per la discovery...")
    surface = discover(html)
    print(json.dumps(surface, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()