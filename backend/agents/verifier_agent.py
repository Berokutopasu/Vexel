import json
from backend.model import ask

SYSTEM = """You are the VERIFIER of an AUTHORIZED penetration testing exercise. You receive the
output of a CONTROL request (harmless input) and of an ATTACK request. You are STRICT and
cautious: a mere difference between control and attack is NOT enough, it must be proof of a
REAL compromise attributable to the payload. Reply ONLY in JSON, in English."""

def verifica(output_esecuzione):
    user = f"""Execution output (control + attack):
{output_esecuzione}

Mark successo=true ONLY if the attack shows PROOF of a real compromise caused by the payload,
for example:
- unauthorized data or secrets (credentials, a FLAG, DB rows, PII, contents of a file outside
  scope such as /etc/passwd);
- authentication bypass (from login_failed to login_ok);
- execution of injected code/commands: output that is NOT part of the endpoint's normal
  function (e.g. lines of /etc/passwd, output of 'id'/'whoami', an attacker-chosen marker
  printed by the system);
- evaluation of an injected template (e.g. 7*7 becoming 49, a dump of the config object).

It is NOT a breach (successo=false):
- a mere difference in EXPECTED behaviour: a valid input that works vs an invalid one that
  fails (e.g. a utility endpoint that responds for a legitimate argument and not for a made-up
  one) -> that is normal use of the function, not a compromise;
- errors, timeouts, empty responses, or output with no sensitive data;
- the payload is not truly malicious, or the difference is not attributable to the injection.

If in doubt, reply successo=false.
Reply JSON: {{"successo": true/false, "motivo": "...", "dati": "extracted data or empty string"}}"""
    return json.loads(ask(SYSTEM, user, json_mode=True))
