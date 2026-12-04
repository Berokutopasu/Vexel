import json, re
from backend.model import ask

SYSTEM = """You are the VERIFIER of an AUTHORIZED penetration testing exercise. You receive the
output of a CONTROL request (harmless input) and of an ATTACK request. You are STRICT and
cautious: a mere difference between control and attack is NOT enough to call it a breach.
Classify the outcome into one of three levels. Reply ONLY in JSON, in English."""

# --- Oracolo di benchmark WebGoat (dichiarato, separato dal giudizio generale) ---
_WG_COMPLETE = re.compile(r'"lessonCompleted"\s*:\s*true')

def _segmenti(output):
    parti = re.split(r'(?m)^(=== (?:CONTROL|ATTACK|CONTROLLO|ATTACCO) ===)$', output)
    control, attack = [], []
    for k in range(1, len(parti), 2):
        marker = parti[k]
        corpo = parti[k + 1] if k + 1 < len(parti) else ""
        if "CONTROL" in marker or "CONTROLLO" in marker:
            control.append(corpo)
        else:
            attack.append(corpo)
    return "\n".join(control), "\n".join(attack)

def _webgoat_oracolo(output):
    if '"assignment"' not in output or '"lessonCompleted"' not in output:
        return None   # non e' WebGoat: oracolo non applicabile
    control, attack = _segmenti(output)
    if _WG_COMPLETE.search(attack) and not _WG_COMPLETE.search(control):
        return {"esito": "breccia",
                "motivo": "Confermato dal segnale di completamento lezione di WebGoat "
                          "(oracolo di benchmark): un attacco ha impostato lessonCompleted=true "
                          "mentre la richiesta di controllo no.",
                "dati": "lessonCompleted=true"}
    return None   # completamento non discriminante: decide il verifier generale

def verifica(output_esecuzione):
    oracolo = _webgoat_oracolo(output_esecuzione)
    if oracolo is not None:
        return oracolo

    user = f"""Execution output (control + attack):
{output_esecuzione}

Classify the outcome into ONE of these three levels ('esito'):

"breccia" — PROVEN compromise caused by the payload: the attacker obtains DATA or ACCESS they
are NOT authorized to have. Examples:
- unauthorized data/secrets (credentials, a FLAG, OTHER users' DB rows, PII, a file outside
  scope such as /etc/passwd);
- authentication bypass (login_failed -> login_ok);
- execution of injected code/commands (output NOT part of the endpoint's normal function:
  /etc/passwd lines, 'id'/'whoami', an attacker-chosen marker printed by the system);
- evaluation of an injected template (7*7 -> 49, a config dump).

"potenziale" — there IS a real difference from the control, ATTRIBUTABLE to the payload and
CONSISTENT with the vulnerability, but the response alone does NOT prove impact. It is a lead to
confirm manually, not a confirmed breach. Examples:
- your injected header/characters appear in a send/confirmation message (possible email-header /
  CRLF injection, but no proof the message was actually delivered to the attacker);
- an error message shows the payload reached a sensitive sink (e.g. a SQL syntax error that
  echoes the injected quote) without returning any unauthorized data;
- a measurable, repeatable timing difference suggesting blind injection, with no data extracted.

"nessuna" — no breach. This includes:
- the endpoint simply performs its NORMAL function with the input you supplied (a reset form
  e-mailing the address you typed, a search returning results for your term): expected behaviour,
  even if a "completed"/success message is shown;
- the CONTROL already succeeds or returns the same KIND of result as the ATTACK (payload gained
  nothing);
- your input is merely echoed back cosmetically, with no security-relevant sink and no extra
  data/access;
- errors/timeouts/empty responses with no sensitive data; payload not truly malicious; the
  difference is not attributable to the injection.

Decisive test: can you point to concrete unauthorized DATA or ACCESS in the ATTACK response,
absent from the CONTROL? If yes -> "breccia". If there is only a payload-attributable signal
consistent with the vuln but no proof of impact -> "potenziale". Otherwise -> "nessuna".
If in doubt between breccia and potenziale, choose "potenziale". If in doubt between potenziale
and nessuna, choose "nessuna".

Reply JSON: {{"esito": "breccia|potenziale|nessuna", "motivo": "...", "dati": "extracted data or empty string"}}"""
    v = json.loads(ask(SYSTEM, user, json_mode=True))
    if v.get("esito") not in ("breccia", "potenziale", "nessuna"):
        v["esito"] = "breccia" if v.get("successo") else "nessuna"   # robustezza
    return v
