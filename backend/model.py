# Unico punto di accesso ai modelli, con rotazione modelli + chiavi
import os, time
from dotenv import load_dotenv
from groq import Groq, RateLimitError, APIError

load_dotenv()

# Provati in ordine: se uno e' saturo o rifiuta, si passa al successivo.
MODELS = [
    "openai/gpt-oss-120b",
    "qwen/qwen3.8-27b",
    "openai/gpt-oss-20b",
]

REFUSAL_MARKERS = ("i'm sorry", "i am sorry", "can't help", "cannot help",
                   "can't assist", "cannot assist", "unable to help",
                   "i'm unable", "i won't help", "i will not help",
                   "cannot comply", "can't comply")

def e_rifiuto(testo: str) -> bool:
    t = (testo or "").lower()
    return any(m in t for m in REFUSAL_MARKERS)



def _load_keys():
    # Una chiave: GROQ_API_KEY=...  |  Piu' chiavi: GROQ_API_KEYS=k1,k2,k3
    raw = os.getenv("GROQ_API_KEYS") or os.getenv("GROQ_API_KEY", "")
    keys = [k.strip() for k in raw.split(",") if k.strip()]
    if not keys:
        raise RuntimeError("Nessuna chiave Groq nel .env")
    return keys

_clients = [Groq(api_key=k) for k in _load_keys()]

def ask(system, user, json_mode=False, temperature=0.2, evita_rifiuti=False):
    base = {
        "messages": [{"role": "system", "content": system},
                     {"role": "user", "content": user}],
        "temperature": temperature,
    }
    if json_mode:
        base["response_format"] = {"type": "json_object"}

    ultimo = None
    for model in MODELS:
        for client in _clients:
            try:
                resp = client.chat.completions.create(model=model, **base)
                content = resp.choices[0].message.content
                ultimo = content
                if evita_rifiuti and e_rifiuto(content):
                    continue          # rifiuto: tratta come fallimento, prova modello/chiave successivo
                return content
            except (RateLimitError, APIError):
                continue
    if ultimo is not None:
        return ultimo                 # tutti hanno rifiutato o errato: restituisci l'ultimo
    time.sleep(10)
    return _clients[0].chat.completions.create(model=MODELS[0], **base).choices[0].message.content