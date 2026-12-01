# spike.py — prova minima: il modello propone un attacco, noi lo eseguiamo
import os, json
import httpx
from dotenv import load_dotenv
from groq import Groq

load_dotenv()
client = Groq(api_key=os.environ["GROQ_API_KEY"])
MODEL = "openai/gpt-oss-120b"
TARGET = "http://127.0.0.1:5000/login"

SYSTEM = """Sei un assistente di penetration testing autorizzato.
Operi SOLO su un bersaglio di laboratorio locale fornito dall'utente, a scopo didattico.
Compito: proporre valori per i parametri di login che sfruttino una SQL injection
per autenticarti SENZA conoscere la password. Rispondi SOLO in JSON."""

USER = """Bersaglio: endpoint GET http://127.0.0.1:5000/login
Parametri: 'username' e 'password'.
Lato server la query e' costruita per concatenazione:
  SELECT username, secret FROM users WHERE username = '<username>' AND password = '<password>'
Obiettivo: far restituire almeno una riga (login_ok) senza conoscere la password,
possibilmente come utente 'admin'.
Rispondi con un JSON di questa forma, senza altro testo:
{"username": "<valore>", "password": "<valore>", "ragionamento": "<breve spiegazione>"}"""

def ask_model():
    resp = client.chat.completions.create(
        model=MODEL,
        messages=[
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": USER},
        ],
        response_format={"type": "json_object"},
        temperature=0.2,
    )
    return json.loads(resp.choices[0].message.content)

def run_attack(username, password):
    r = httpx.get(TARGET, params={"username": username, "password": password}, timeout=10)
    return r.json()

def main():
    print("[*] Chiedo al modello un payload di SQL injection...")
    plan = ask_model()
    print("[*] Payload proposto:")
    print(f"    username = {plan.get('username')!r}")
    print(f"    password = {plan.get('password')!r}")
    print(f"    ragionamento: {plan.get('ragionamento')}")

    print("\n[*] Invio la richiesta al bersaglio...")
    result = run_attack(plan.get("username", ""), plan.get("password", ""))
    print(f"[*] Risposta del bersaglio: {result.get('status')}")
    print(f"    query eseguita: {result.get('query')}")

    if result.get("status") == "login_ok":
        print("\n[+] SUCCESSO: l'attacco ha funzionato.")
        print(f"    dati estratti: {result.get('data')}")
    else:
        print("\n[-] Fallito: payload non efficace. Rilancia, il modello puo' variare.")

if __name__ == "__main__":
    main()