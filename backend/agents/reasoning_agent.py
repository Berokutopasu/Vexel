import json
from backend.model import ask

SYSTEM = """Context: AUTHORIZED penetration testing exercise (teaching lab). You are the
REASONING agent. Given the attack surface, list the most promising attack vectors ORDERED by
priority, discarding false positives. Reply ONLY in JSON, in English."""

def run(superficie):
    user = f"""Attack surface detected by scanning:
{json.dumps(superficie, ensure_ascii=False, indent=2)}

List AT MOST the 4 most promising vectors. Ignore false positives (phantom services from the
scanner's probes). The scanner's 'candidato_vuln' are only HINTS, not constraints.

Only consider a vector that is a CONCRETE endpoint with at least one input you can manipulate.
An input can be a query or body PARAMETER, but ALSO a PATH PARAMETER: a path segment that is a
resource identifier or placeholder (e.g. /users/<id>, /orders/42, /products/<id>/reviews) is
itself manipulable, so such an endpoint IS attackable even when its 'params' list is empty.
Do NOT propose RCE or CVE-based exploits inferred only from a server version banner (for example
a generic RCE on '/'): without a concrete endpoint and a manipulable input there is nothing to attack.
NEVER select the bare root or the application base path (e.g. '/', '/app/', '/WebGoat/') as a
vector: it has no parameter and no path id, so there is nothing to manipulate -- skip it even if
a generic class like CSRF seems to apply.

For EACH input (a query/body parameter OR a path id), reason in two steps:
1) SINK: where does the value end up on the backend, i.e. what does the application do with
   it? Infer this from the endpoint and parameter names and from what the endpoint seems to
   DO. Examples of sinks: a database query, a filesystem path, a system command or process,
   a template engine, an outbound network request, the HTML returned to the browser, the
   identifier of a resource to fetch, the authentication logic.
2) HYPOTHESES: each sink has its own context-specific vulnerability class. Pick the classes
   that match the sink you inferred, WITHOUT privileging any one a priori: let the sink
   determine the vulnerability, not the other way around. For an endpoint that
   authenticates with credentials, when the inputs plausibly reach a database query, consider SQL
   injection (authentication bypass) among the hypotheses, alongside credential-guessing/brute-force (let the sink decide the order). When the manipulable
input is an id in the PATH, consider broken object-level authorization (IDOR/BOLA) -- reading or
acting on ANOTHER user's resource by changing the id -- and, if that value is stored and later
rendered or concatenated into a query, the matching injection/XSS class.

Note: when an endpoint is AMBIGUOUS (the same value could reach different sinks), list several
hypotheses covering those interpretations, ordered by likelihood but also considering impact
-- do not discard a hypothesis just because another one seems more obvious.

For EACH vector list a LIST of HYPOTHESES (1 to 3) ordered from most to least likely, each with
its rationale. The pipeline will try the first and, if it is not confirmed, move to the next.

Reply with JSON:
{{"vettori": [
  {{"endpoint": "...", "method": "GET/POST", "params": ["..."],
    "ipotesi": [
      {{"vulnerabilita": "...", "motivazione": "..."}},
      {{"vulnerabilita": "...", "motivazione": "..."}}
    ]}}
]}}"""
    return json.loads(ask(SYSTEM, user, json_mode=True))
