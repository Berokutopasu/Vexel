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

def _load_keys():
    # Una chiave: GROQ_API_KEY=...  |  Piu' chiavi: GROQ_API_KEYS=k1,k2,k3
    raw = os.getenv("GROQ_API_KEYS") or os.getenv("GROQ_API_KEY", "")
    keys = [k.strip() for k in raw.split(",") if k.strip()]
    if not keys:
        raise RuntimeError("Nessuna chiave Groq nel .env")
    return keys

_clients = [Groq(api_key=k) for k in _load_keys()]

def ask(system: str, user: str, json_mode: bool = False, temperature: float = 0.2) -> str:
    """Prova le combinazioni modello x chiave finche' una risponde."""
    base = {
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "temperature": temperature,
    }
    if json_mode:
        base["response_format"] = {"type": "json_object"}

    for model in MODELS:
        for client in _clients:
            try:
                resp = client.chat.completions.create(model=model, **base)
                return resp.choices[0].message.content
            except (RateLimitError, APIError):
                continue  # satura/errore: prova chiave o modello successivo
    # tutte esaurite: aspetta (limiti al minuto) e riprova una volta
    time.sleep(10)
    resp = _clients[0].chat.completions.create(model=MODELS[0], **base)
    return resp.choices[0].message.content