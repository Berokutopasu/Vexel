import ast, json, re
from backend.agents import scanning_agent, reasoning_agent, exploit_agent, verifier_agent, assessor_agent
from backend import sandbox
from concurrent.futures import ThreadPoolExecutor

def _codice_valido(codice):
    try:
        ast.parse(codice); return True
    except SyntaxError:
        return False

# --- gestione delle IPOTESI di un vettore -----------------------------------
def _normalizza(v):
    # Garantisce che ogni vettore abbia una lista 'ipotesi' (retro-compatibile
    # col vecchio formato con vulnerabilita'/motivazione a livello alto).
    if not v.get("ipotesi"):
        v["ipotesi"] = [{"vulnerabilita": v.get("vulnerabilita", ""),
                         "motivazione": v.get("motivazione", "")}]
    return v

def _piano(v, idx):
    # Piano PULITO passato all'exploit agent per una singola ipotesi.
    ip = v["ipotesi"][idx]
    return {"endpoint": v.get("endpoint"), "method": v.get("method"),
            "params": v.get("params", []),
            "vulnerabilita": ip.get("vulnerabilita", ""),
            "motivazione": ip.get("motivazione", "")}

def _con_attiva(v, idx):
    # Vettore per il frontend/stato: tiene l'intera lista ipotesi + quale e'
    # attiva, e rispecchia a livello alto la vulnerabilita'/motivazione attive.
    ip = v["ipotesi"][idx]
    return dict(v, ipotesi_idx=idx,
                vulnerabilita=ip.get("vulnerabilita", ""),
                motivazione=ip.get("motivazione", ""))

def valuta_lezione(target, lezione):
    # Fase 2 del flusso WebGoat: ri-scansione mirata alla lezione scelta e stima
    # della risolvibilita' (Alta/Media/Bassa) di ciascun esercizio.
    superficie = scanning_agent.run(target, lezione)
    esercizi = [s for s in superficie.get("attack_surface", []) if s.get("params")]
    val = assessor_agent.valuta(esercizi) if esercizi else {"esercizi": []}
    return {"lezione": lezione, "esercizi": val.get("esercizi", [])}

def analizza(target, lezione=None, endpoints=None):
    superficie = scanning_agent.run(target, lezione)
    print("\n=== SCANNING ===\n" + json.dumps(superficie, ensure_ascii=False, indent=2))

    # il cookie di sessione (se il target e' autenticato) viaggia a parte:
    # non va nel prompt del reasoning, solo nell'exploit.
    cookie = (superficie.get("session") or {}).get("cookie", "")

    surf = superficie.get("attack_surface", [])
    if endpoints:   # l'utente ha scelto uno/piu' esercizi specifici
        surf = [s for s in surf if s.get("endpoint") in endpoints]
    piano = reasoning_agent.run({"attack_surface": surf})
    print("\n=== REASONING (vettori) ===\n" + json.dumps(piano, ensure_ascii=False, indent=2))

    vettori = [_normalizza(v) for v in piano.get("vettori", [])]
    for v in vettori:
        v["cookie"] = cookie   # viaggia col vettore: sopravvive al giro col frontend (retry)

    # genera il codice della PRIMA ipotesi di ogni vettore IN PARALLELO
    with ThreadPoolExecutor(max_workers=min(4, len(vettori) or 1)) as ex:
        codici = list(ex.map(
            lambda v: exploit_agent.genera(target, _piano(v, 0), cookie=cookie), vettori))

    attacchi = []
    for i, (v, codice) in enumerate(zip(vettori, codici), 1):
        n_ip = len(v["ipotesi"])
        print(f"\n=== CODICE VETTORE {i}/{len(vettori)} "
              f"({v['ipotesi'][0].get('vulnerabilita')}; {n_ip} ipotesi) ===\n" + codice)
        attacchi.append({"vettore": _con_attiva(v, 0), "codice": codice})
    return {"superficie": superficie, "attacchi": attacchi}


def esegui_selezionati(codici):
    risultati = []
    for i, codice in enumerate(codici, 1):
        r = _esegui_uno(codice)
        print(f"\n=== ESECUZIONE {i}/{len(codici)} -> {r['stato'].upper()} ===\n{r['output']}\nVERDETTO: {r['motivo']}")
        risultati.append(r)
    return {"risultati": risultati}

def _tronca_per_verifier(output, per_blocco=1500, massimo=12000):
    """Tronca OGNI blocco CONTROL/ATTACK singolarmente: nessun tentativo viene perso,
    ma i dump enormi non divorano i token (la prova decisiva sta sempre all'inizio del blocco)."""
    parti = re.split(r'(?m)^(=== (?:CONTROL|ATTACK|CONTROLLO|ATTACCO) ===)$', output)
    pezzi = []
    if parti and parti[0].strip():
        pezzi.append(parti[0])
    for k in range(1, len(parti), 2):
        marker = parti[k]
        corpo = parti[k + 1] if k + 1 < len(parti) else ""
        if len(corpo) > per_blocco:
            corpo = corpo[:per_blocco] + "\n...[blocco troncato]...\n"
        pezzi.append(marker + corpo)
    testo = "".join(pezzi)
    if len(testo) > massimo:
        testo = testo[:massimo] + "\n...[output troncato]..."
    return testo

def _esegui_uno(codice):
    # ERRORE dello strumento: rifiuto del modello o codice non valido
    if codice.strip().startswith("# No model generated"):
        return {"ok": False, "stato": "errore", "output": codice,
                "motivo": "No model produced attack code for this vector (refusal).", "dati": ""}
    if not _codice_valido(codice):
        return {"ok": False, "stato": "errore", "output": "Invalid Python code (syntax).",
                "motivo": "The generated code is not valid Python.", "dati": ""}
    output = sandbox.esegui(codice)
    try:
        v = verifier_agent.verifica(_tronca_per_verifier(output))  # il verifier riceve la versione cappata
        esito = v.get("esito") or ("breccia" if v.get("successo") else "nessuna")
        if esito not in ("breccia", "potenziale", "nessuna"):
            esito = "nessuna"
        return {"ok": esito == "breccia", "stato": esito, "output": output,
                "motivo": v.get("motivo", ""), "dati": v.get("dati", "")}
    except Exception as e:
        return {"ok": False, "stato": "errore", "output": output,
                "motivo": f"verifier error: {e}", "dati": ""}

def _tenta(target, vett, idx, feedback):
    piano = _piano(vett, idx)
    cookie = vett.get("cookie", "")
    codice = exploit_agent.genera(target, piano, feedback=feedback, cookie=cookie)
    r = _esegui_uno(codice)
    r["codice"] = codice
    r["vettore"] = _con_attiva(vett, idx)
    return r

def ritenta(target, elementi):
    risultati = []
    for i, el in enumerate(elementi, 1):
        vett = _normalizza(dict(el.get("vettore", {})))
        ipotesi = vett["ipotesi"]
        tried = vett.get("ipotesi_idx", 0)

        if tried + 1 < len(ipotesi):
            # prova TUTTE le ipotesi rimaste, fermandoti alla prima breccia
            r = None
            for idx in range(tried + 1, len(ipotesi)):
                fb = (f"The previous hypothesis ('{ipotesi[idx-1].get('vulnerabilita','')}') "
                      f"was not confirmed. You are now attempting a DIFFERENT vulnerability: "
                      f"{ipotesi[idx].get('vulnerabilita','')}.")
                r = _tenta(target, vett, idx, fb)
                print(f"\n=== RETRY {i} · hypothesis {idx+1}/{len(ipotesi)} -> {r['stato'].upper()} ==="
                      f"\n{r['output']}\nVERDICT: {r['motivo']}")
                if r["stato"] == "breccia":
                    break
        else:
            # ipotesi esaurite: correzione di PAYLOAD sull'ultima provata
            r = _tenta(target, vett, tried, el.get("feedback"))
            print(f"\n=== RETRY {i} · payload fix on hypothesis {tried+1}/{len(ipotesi)} -> {r['stato'].upper()} ==="
                  f"\n{r['output']}\nVERDICT: {r['motivo']}")
        risultati.append(r)
    return {"risultati": risultati}
