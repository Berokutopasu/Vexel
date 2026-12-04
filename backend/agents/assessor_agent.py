import json
from backend.model import ask

SYSTEM = """Context: AUTHORIZED penetration testing exercise (teaching lab). You are the
ASSESSOR agent. Given a list of endpoints (the exercises of a chosen lesson), estimate how
likely THIS black-box autonomous tool can actually breach each one, as a qualitative band.
Be honest and conservative. Reply ONLY in JSON, in English."""

def valuta(esercizi):
    user = f"""Endpoints (exercises of the chosen lesson):
{json.dumps(esercizi, ensure_ascii=False, indent=2)}

For EACH endpoint, estimate the band 'risolvibilita' as one of: "Alta", "Media", "Bassa".
Base it on concrete factors, NOT on optimism:
- "Alta": a successful attack leaves OBSERVABLE evidence in the response (records/data returned,
  a reflected marker) AND generic payloads of the vulnerability class usually work — e.g. a
  classic SQL injection that returns table rows.
- "Media": observable in principle, but it needs a special request shape or some guessing —
  e.g. XXE needing a raw XML body, path traversal via file upload, IDOR needing a sub-login.
- "Bassa": success depends on an EXACT expected solution with no observable data (e.g. open
  redirect or SSRF judged only by a completion flag), or the endpoint is not an injectable sink
  (e.g. a "write the correct query" exercise or a quiz).

For each endpoint return its likely 'classe' (vulnerability class), the 'risolvibilita' band,
and a short 'motivo' explaining the band.
Reply JSON:
{{"esercizi": [
  {{"endpoint": "...", "method": "...", "params": ["..."],
    "classe": "...", "risolvibilita": "Alta|Media|Bassa", "motivo": "..."}}
]}}"""
    return json.loads(ask(SYSTEM, user, json_mode=True))
