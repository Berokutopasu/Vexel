# test_report.py  -  prova rapida del generatore PDF (niente pipeline, niente LLM)
# Uso (nel venv con fpdf2):  python test_report.py   ->  crea vexel_report_test.pdf
from backend.report_pdf import generate_report_pdf

target = "http://127.0.0.1:5005"

# risultati finti ma nella STESSA forma di quelli di Vexel
risultati = [
    {
        "stato": "breccia",
        "motivo": "L'attacco ha restituito l'intera tabella clienti (PII e numeri di carta) assenti nel controllo, dimostrando esfiltrazione via SQL injection.",
        "dati": "101,Joe,Snow,987654321,VISA;102,John,Smith,2435600002222,MC;103,Jane,Plane,123456789,MC",
        "output": ("=== CONTROL ===\n200\n[]\n=== ATTACK ===\n200\n" + "RIGA_DATI_" * 300),
        "vettore": {
            "vulnerabilita": "SQL Injection (esfiltrazione)",
            "endpoint": "/api/clienti",
            "method": "GET",
            "ipotesi": [{"vulnerabilita": "SQL Injection"}, {"vulnerabilita": "NoSQL Injection"}],
            "ipotesi_idx": 0,
        },
    },
    {
        "stato": "potenziale",
        "motivo": "Header Bcc iniettato riflesso nella conferma d'invio, ma nessuna prova di consegna: possibile email header injection da confermare.",
        "dati": "",
        "output": ("=== CONTROL ===\n200\nmail a test@example.com\n=== ATTACK ===\n200\n"
                   "mail a victim@example.com" + "Z" * 400 + "Bcc:attacker@evil.com"),
        "vettore": {"vulnerabilita": "Email header injection", "endpoint": "/api/login", "method": "POST"},
    },
    {
        "stato": "nessuna",
        "motivo": "Risposte di controllo e attacco identiche: nessun dato o accesso non autorizzato.",
        "dati": "",
        "output": ('=== CONTROL ===\n500\n'
                   '{\n "timestamp" : "2026-12-04T16:29:30.227Z",\n "status" : 500,\n'
                   ' "error" : "Internal Server Error",\n'
                   ' "trace" : "org.springframework.web.multipart.MultipartException: Failed to parse multipart servlet request\\n\\tat org.springframework.web.multipart.support.StandardMultipartHttpServletRequest.handleParseFailure(StandardMultipartHttpServletRequest.java:134)\\n\\tat org.springframework.web.multipart.support.StandardMultipartHttpServletRequest.parseRequest(StandardMultipartHttpServletRequest.java:112)"\n}\n'
                   '=== ATTACK ===\n500\n'
                   '{\n "timestamp" : "2026-12-04T16:29:31.100Z",\n "status" : 500,\n "error" : "Internal Server Error"\n}'),
        "vettore": {"vulnerabilita": "Open Redirect", "endpoint": "/api/redirect", "method": "GET"},
    },
    {
        "stato": "errore",
        "motivo": "Il codice generato non e' Python valido.",
        "dati": "",
        "output": "Invalid Python code (syntax).",
        "vettore": {"vulnerabilita": "XSS", "endpoint": "/api/search", "method": "GET"},
    },
]

# remediation nella forma del report_agent, con un elemento "sbagliato" (stringa) per testare la robustezza
remediation = [
    {"classe": "SQL Injection", "spiegazione": "Query costruita per concatenazione.",
     "rimedio": "Usa query parametrizzate.",
     "esempio": "import sqlite3\\n\\ndef cerca_clienti(q):\\n    conn = sqlite3.connect('shop.db')\\n    cur = conn.cursor()\\n    # query parametrizzata: l'input non viene mai concatenato nella stringa SQL\\n    cur.execute(\"SELECT nome, email FROM clienti WHERE nome LIKE ?\", ('%' + q + '%',))\\n    return cur.fetchall()"},
    {"classe": "Email header injection", "spiegazione": "Input usato in header email.",
     "rimedio": "Rimuovi CR/LF dall'input e valida gli indirizzi.",
     "esempio": "email = re.sub(r'[\\r\\n]', '', email)"},
    "questo elemento e' una stringa, non un dict",   # test robustezza
    # (manca di proposito la 4a: testa il guard sull'indice)
]

pdf = generate_report_pdf(target, risultati, remediation)
with open("vexel_report_test.pdf", "wb") as f:
    f.write(pdf)
print(f"OK -> vexel_report_test.pdf ({len(pdf)} bytes)")
