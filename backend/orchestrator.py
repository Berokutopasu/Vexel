# backend/orchestrator.py
from backend.agents import scanning, reasoning, exploit
from backend import sandbox
import ast


def _codice_valido(codice):
    """Funzione di validazione del codice dopo modifica utente lato frontend in fase di exploit"""
    try:
        ast.parse(codice)
        return True
    except SyntaxError:
        return False

def run(target, emit, confirm):
    """
    Esegue la pipeline sul target.
    emit(evento: dict)       -> riporta lo stato (CLI oggi, server/SSE domani)
    confirm(proposta: dict)  -> cancello umano, ritorna una decisione:
                                {"azione": "approva"|"modifica"|"rifiuta", "codice"?: str}
    """
    emit({"fase": "scanning", "stato": "in_corso", "target": target})
    superficie = scanning.run(target)
    emit({"fase": "scanning", "stato": "fatto", "risultato": superficie})

    emit({"fase": "reasoning", "stato": "in_corso"})
    piano = reasoning.run(superficie)
    emit({"fase": "reasoning", "stato": "fatto", "risultato": piano})

    codice = exploit.genera(target, piano)
    while True:
        emit({"fase": "exploit", "stato": "codice_pronto", "codice": codice})
        decisione = confirm({"fase": "exploit", "codice_proposto": codice})
        if decisione["azione"] == "rifiuta":
            emit({"fase": "exploit", "stato": "annullato"})
            return None
        codice = decisione.get("codice", codice)   # eventuale modifica dell'utente
        if _codice_valido(codice):
            break
        emit({"fase": "exploit", "stato": "codice_non_valido",
              "errore": "Non e' Python valido, correggilo."})

    emit({"fase": "exploit", "stato": "in_esecuzione"})
    risultato = sandbox.esegui(codice)
    emit({"fase": "exploit", "stato": "fatto", "risultato": risultato})
    return risultato
  