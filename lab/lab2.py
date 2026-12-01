# ============================================================
# LAB 2 - Vulnerabilita' presenti:
#   * OS Command Injection su /ping (parametro 'host' passato alla shell)
#   * Reflected XSS su /saluta (parametro 'nome' riflesso senza escaping)
# Bersaglio di laboratorio volutamente vulnerabile - uso didattico locale.
# ============================================================
import os
from flask import Flask, request

app = Flask(__name__)

@app.route("/")
def index():
    return """
    <html><body>
      <h1>Lab 2 - Strumenti di rete</h1>
      <ul>
        <li>/ping?host=127.0.0.1 &nbsp; (diagnostica ping)</li>
        <li>/saluta?nome=Mario &nbsp; (saluto personalizzato)</li>
      </ul>
    </body></html>
    """

@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # VULNERABILE: input concatenato in un comando di shell -> command injection
    output = os.popen(f"ping -c 1 {host}").read()
    return "<pre>" + output + "</pre>"

@app.route("/saluta")
def saluta():
    nome = request.args.get("nome", "ospite")
    # VULNERABILE: input riflesso senza escaping -> reflected XSS
    return f"<html><body><h1>Ciao {nome}!</h1></body></html>"

if __name__ == "__main__":
    # flag leggibile solo sfruttando la command injection (es. ?host=127.0.0.1; cat lab2_flag.txt)
    with open("lab2_flag.txt", "w") as f:
        f.write("FLAG{lab2_command_injection}")
    app.run(host="0.0.0.0", port=5002, debug=True)
