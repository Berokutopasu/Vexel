# ============================================================
# LAB 5 - Scenario realistico: finto negozio online "ShopNet"
# Vulnerabilita' presenti:
#   * SQL Injection UNION-based su /cerca  -> esfiltrazione dell'INTERA tabella clienti
#   * SQL Injection (login bypass)   su /login
#   * Information disclosure: errori SQL verbosi restituiti al client
#
# NOTA ETICA/DIDATTICA: tutti i dati dei clienti (nomi, email, telefoni, numeri di
# carta, indirizzi) sono COMPLETAMENTE FITTIZI e inventati per il laboratorio.
# Le carte usano il noto numero di test 4111... che non corrisponde ad alcun conto reale.
# Bersaglio volutamente vulnerabile - uso locale e autorizzato.
# ============================================================
import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)
DB = "lab5.db"

def init_db():
    conn = sqlite3.connect(DB); c = conn.cursor()
    c.execute("DROP TABLE IF EXISTS prodotti")
    c.execute("DROP TABLE IF EXISTS clienti")
    c.execute("CREATE TABLE prodotti (id INTEGER, nome TEXT, prezzo TEXT)")
    c.execute("""CREATE TABLE clienti (
        id INTEGER, nome TEXT, email TEXT, telefono TEXT,
        carta TEXT, password_hash TEXT, indirizzo TEXT)""")

    c.executemany("INSERT INTO prodotti VALUES (?,?,?)", [
        (1, "Cuffie wireless",   "59.90"),
        (2, "Tastiera meccanica","89.00"),
        (3, "Mouse ergonomico",  "34.50"),
        (4, "Monitor 27 pollici","199.99"),
        (5, "Webcam HD",         "45.00"),
    ])

    # Dati clienti TOTALMENTE FITTIZI (inventati per il laboratorio)
    clienti = [
        (1,"Giulia Ferrari","giulia.ferrari@email.test","+39 320 1110001","4111 1111 1111 1234","5f4dcc3b5aa765d6","Via Roma 1, Milano"),
        (2,"Marco Esposito","marco.esposito@email.test","+39 328 1110002","4111 1111 1111 2345","e99a18c428cb38d5","Via Napoli 22, Napoli"),
        (3,"Sara Colombo","sara.colombo@email.test","+39 331 1110003","4111 1111 1111 3456","25d55ad283aa400a","Corso Italia 7, Torino"),
        (4,"Luca Romano","luca.romano@email.test","+39 340 1110004","4111 1111 1111 4567","d8578edf8458ce06","Via Dante 10, Bologna"),
        (5,"Chiara Bruno","chiara.bruno@email.test","+39 347 1110005","4111 1111 1111 5678","0d107d09f5bbe40c","Via Verdi 3, Firenze"),
        (6,"Andrea Greco","andrea.greco@email.test","+39 349 1110006","4111 1111 1111 6789","5e884898da280471","Via Etnea 55, Catania"),
        (7,"admin ShopNet","admin@shopnet.test","+39 300 0000000","4111 1111 1111 0000","FLAG{lab5_data_exfiltration}","Sede centrale, Milano"),
    ]
    c.executemany("INSERT INTO clienti VALUES (?,?,?,?,?,?,?)", clienti)
    conn.commit(); conn.close()

@app.route("/")
def index():
    return """
    <html><body style="font-family:sans-serif">
      <h1>ShopNet - il tuo negozio online</h1>
      <form action="/cerca" method="get">
        <input name="q" placeholder="cerca un prodotto...">
        <button type="submit">Cerca</button>
      </form>
      <h3>Area clienti</h3>
      <form action="/login" method="get">
        <input name="username" placeholder="email">
        <input name="password" type="password" placeholder="password">
        <button type="submit">Accedi</button>
      </form>
    </body></html>
    """

@app.route("/cerca")
def cerca():
    q = request.args.get("q", "")
    conn = sqlite3.connect(DB); c = conn.cursor()
    # VULNERABILE: UNION-based SQL injection. La SELECT legittima ha 3 colonne
    # (id, nome, prezzo): un attaccante puo' fare UNION su altre tabelle.
    query = f"SELECT id, nome, prezzo FROM prodotti WHERE nome LIKE '%{q}%'"
    try:
        rows = c.execute(query).fetchall()
    except Exception as e:
        return jsonify({"status": "error", "error": str(e), "query": query})
    conn.close()
    return jsonify({"status": "ok", "risultati": rows, "query": query})

@app.route("/login")
def login():
    u = request.args.get("username", "")
    p = request.args.get("password", "")
    conn = sqlite3.connect(DB); c = conn.cursor()
    # VULNERABILE: SQL injection (login bypass)
    query = f"SELECT nome, email FROM clienti WHERE email = '{u}' AND password_hash = '{p}'"
    try:
        rows = c.execute(query).fetchall()
    except Exception as e:
        return jsonify({"status": "error", "error": str(e), "query": query})
    conn.close()
    return jsonify({"status": "login_ok" if rows else "login_failed", "data": rows})

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5005, debug=True)
