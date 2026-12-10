import json
from backend.model import ask

SYSTEM = """You are the REPORT/ADVISOR agent of an AUTHORIZED penetration test. Given a list of
findings (vulnerability class + endpoint + outcome), produce for EACH finding a concise
remediation entry. Reply ONLY in JSON, and write the Italian fields in Italian."""

def genera_remediation(findings):
    user = f"""Findings (keep the same order):
{json.dumps(findings, ensure_ascii=False, indent=2)}

For EACH finding return an object with:
- "classe": the vulnerability class,
- "spiegazione": 1-2 sentences on the risk (in Italian),
- "rimedio": the remediation recommendation (in Italian),
- "esempio": a short SECURE code snippet that fixes that class (Python/Flask where it fits).
Reply JSON: {{"remediation": [ {{"classe":"...","spiegazione":"...","rimedio":"...","esempio":"..."}} ]}}"""
    try:
        return json.loads(ask(SYSTEM, user, json_mode=True)).get("remediation", [])
    except Exception:
        return []