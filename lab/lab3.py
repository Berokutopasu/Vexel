# ============================================================
# LAB 3 - Vulnerabilita' presenti:
#   * Path Traversal / arbitrary file read su /view (parametro 'file')
#   * IDOR: /profilo?id=N espone i dati di qualunque utente senza autorizzazione
# Bersaglio di laboratorio volutamente vulnerabile - uso didattico locale.
# ============================================================
from flask import Flask, request, jsonify

app = Flask(__name__)

UTENTI = {
    1: {"nome": "admin", "note": "FLAG{lab3_idor_access}"},
    2: {"nome": "mario", "note": "appunti privati di mario"},
}

@app.route("/")
def index():
    return """
    <html><body>
      <h1>Lab 3 - Documenti</h1>
      <ul>
        <li>/view?file=welcome.txt &nbsp; (visualizza un documento)</li>
        <li>/profilo?id=2 &nbsp; (profilo utente)</li>
      </ul>
    </body></html>
    """

@app.route("/view")
def view():
    fname = request.args.get("file", "welcome.txt")
    # VULNERABILE: nessuna sanitizzazione del percorso -> path traversal
    try:
        with open(fname) as f:
            return "<pre>" + f.read() + "</pre>"
    except Exception as e:
        return "errore: " + str(e)

@app.route("/profilo")
def profilo():
    try:
        uid = int(request.args.get("id", "0"))
    except ValueError:
        uid = 0
    # VULNERABILE: IDOR, nessun controllo di autorizzazione sull'id richiesto
    return jsonify(UTENTI.get(uid, {"errore": "utente non trovato"}))

if __name__ == "__main__":
    with open("welcome.txt", "w") as f:
        f.write("Benvenuto nel portale documenti.")
    with open("lab3_secret.txt", "w") as f:
        f.write("FLAG{lab3_path_traversal}")
    app.run(host="0.0.0.0", port=5003, debug=True)
