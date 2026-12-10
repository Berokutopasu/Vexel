# backend/report_pdf.py
from fpdf import FPDF
from datetime import datetime
import re

_STATO = {
    "breccia":    ("BRECCIA",         (26, 127, 55)),
    "potenziale": ("POTENZIALE",      (59, 130, 246)),
    "nessuna":    ("NESSUNA BRECCIA", (154, 103, 0)),
    "errore":     ("ERRORE",          (180, 35, 24)),
}

class PDFReport(FPDF):
    def header(self):
        self.set_font('Helvetica', 'B', 15); self.set_text_color(31, 42, 68)
        self.cell(0, 10, 'Vexel - Report di Penetration Test', 0, 1, 'C')
        self.set_draw_color(31, 42, 68); self.line(10, self.get_y(), 200, self.get_y())
        self.ln(4); self.set_text_color(0, 0, 0)

    def footer(self):
        self.set_y(-15); self.set_font('Helvetica', 'I', 8); self.set_text_color(128, 128, 128)
        self.cell(0, 10, f'Pagina {self.page_no()}  |  Vexel - Break . Verify . Advise', 0, 0, 'C')

def _wrap(text, n=90):
    righe = []
    for line in (text or "").split("\n"):
        parti = []
        for tok in line.split(" "):
            while len(tok) > n:
                parti.append(tok[:n]); tok = tok[n:]
            parti.append(tok)
        righe.append(" ".join(parti))
    return "\n".join(righe)

def _codice(txt):
    """Rende leggibili i blocchi di codice/evidenza: converte le sequenze di
    escape letterali (\\n, \\t, \\r) - prodotte dalle stringhe JSON e
    dall'output dell'LLM - in veri a capo e indentazioni."""
    if not isinstance(txt, str): txt = str(txt)
    txt = txt.replace('\\r\\n', '\n').replace('\\n', '\n').replace('\\r', '\n')
    txt = txt.replace('\\t', '    ').replace('\t', '    ')
    return txt

def safe_text(text):
    if not isinstance(text, str): text = str(text)
    text = text.replace('\x00', '')
    rep = {'‘': "'", '’': "'", '“': '"', '”': '"', '–': '-',
           '—': '--', '…': '...', ' ': ' ', '•': '-', '→': '->',
           '≤': '<=', '≥': '>='}
    for a, b in rep.items(): text = text.replace(a, b)
    return _wrap(text.encode('latin-1', 'replace').decode('latin-1'))

def _blocchi(output):
    parti = re.split(r'(?m)^(=== (?:CONTROL|ATTACK|CONTROLLO|ATTACCO) ===)\s*$', output or "")
    out = []
    for k in range(1, len(parti), 2):
        marker = parti[k]
        corpo = (parti[k + 1] if k + 1 < len(parti) else "").strip()
        tipo = "Controllo" if "CONTROL" in marker else "Attacco"
        out.append((tipo, corpo))
    return out

def _mc(pdf, h, txt, wrap="WORD"):
    pdf.set_x(pdf.l_margin)
    try:
        pdf.multi_cell(0, h, safe_text(txt), wrapmode=wrap)
    except TypeError:
        pdf.multi_cell(0, h, safe_text(txt))

def generate_report_pdf(target, risultati, remediation):
    if not isinstance(remediation, list): remediation = []
    pdf = PDFReport(); pdf.set_margins(15, 20, 15)
    pdf.set_auto_page_break(True, margin=20); pdf.add_page()

    pdf.set_font('Helvetica', 'I', 10); pdf.set_text_color(128, 128, 128)
    pdf.cell(0, 8, f'Generato il: {datetime.now().strftime("%d/%m/%Y %H:%M")}', 0, 1, 'R')
    pdf.set_font('Helvetica', 'B', 11); pdf.set_text_color(30, 41, 59)
    _mc(pdf, 8, f'Target: {target}')
    conta = {k: 0 for k in _STATO}
    for r in risultati:
        if isinstance(r, dict):
            conta[r.get("stato", "")] = conta.get(r.get("stato", ""), 0) + 1
    pdf.set_font('Helvetica', '', 10); pdf.set_text_color(71, 85, 105)
    _mc(pdf, 6, 'Esiti -> ' + "   ".join(f'{_STATO[k][0]}: {conta.get(k, 0)}' for k in _STATO))
    pdf.set_font('Helvetica', 'I', 9)
    _mc(pdf, 5, "Test autorizzato su bersaglio di proprieta' / laboratorio didattico.")
    pdf.ln(4); pdf.set_text_color(0, 0, 0)

    for i, r in enumerate(risultati):
        if not isinstance(r, dict): continue
        v = r.get("vettore") or {}
        rem = remediation[i] if (i < len(remediation) and isinstance(remediation[i], dict)) else {}
        lab, col = _STATO.get(r.get("stato", ""), ("NESSUNA BRECCIA", (154, 103, 0)))

        pdf.set_font('Helvetica', 'B', 12); pdf.set_text_color(30, 41, 59)
        _mc(pdf, 7, v.get("vulnerabilita", "(vettore)"))
        pdf.set_font('Helvetica', 'B', 10); pdf.set_text_color(*col)
        pdf.set_x(pdf.l_margin); pdf.cell(0, 6, safe_text('[' + lab + ']'), 0, 1, 'L')
        pdf.set_text_color(0, 0, 0)

        pdf.set_font('Helvetica', '', 10); pdf.set_text_color(71, 85, 105)
        _mc(pdf, 6, f'Endpoint: {v.get("endpoint", "-") or "-"}   Metodo: {v.get("method", "-") or "-"}')
        pdf.set_text_color(0, 0, 0)
        if r.get("motivo"):
            pdf.set_font('Helvetica', '', 10); _mc(pdf, 6, 'Verdetto: ' + str(r.get("motivo", "")))
        if r.get("dati"):
            pdf.set_font('Helvetica', 'B', 10); _mc(pdf, 6, 'Dati estratti: ' + str(r.get("dati", "")), wrap="CHAR")

        blocchi = _blocchi((r.get("output") or "")[:8000])
        if blocchi:
            pdf.ln(1); pdf.set_font('Helvetica', 'B', 9); pdf.set_text_color(59, 130, 246)
            pdf.set_x(pdf.l_margin); pdf.cell(0, 6, 'Evidenza', 0, 1, 'L')
            n_att = 0
            for tipo, corpo in blocchi:
                if tipo == "Attacco":
                    n_att += 1
                    if n_att > 2:
                        continue
                etich = tipo if tipo == "Controllo" else ("Attacco " + str(n_att))
                etcol = (120, 120, 120) if tipo == "Controllo" else col
                pdf.set_font('Helvetica', 'B', 8); pdf.set_text_color(*etcol)
                pdf.set_x(pdf.l_margin); pdf.cell(0, 5, etich, 0, 1, 'L')
                pdf.set_font('Courier', '', 8); pdf.set_text_color(60, 60, 60)
                _mc(pdf, 4, _codice(corpo)[:1200], wrap="WORD")
            tot = sum(1 for t, _ in blocchi if t == "Attacco")
            if tot > 2:
                pdf.set_font('Helvetica', 'I', 8); pdf.set_text_color(120, 120, 120)
                _mc(pdf, 4, "... e altri " + str(tot - 2) + " tentativi di attacco (non mostrati).")
            pdf.set_text_color(0, 0, 0)

        if rem:
            pdf.ln(1); pdf.set_font('Helvetica', 'B', 10); pdf.set_text_color(30, 41, 59)
            pdf.set_x(pdf.l_margin); pdf.cell(0, 6, 'Remediation', 0, 1, 'L')
            pdf.set_font('Helvetica', '', 10); pdf.set_text_color(71, 85, 105)
            if rem.get("spiegazione"): _mc(pdf, 6, str(rem["spiegazione"]))
            if rem.get("rimedio"):     _mc(pdf, 6, 'Raccomandazione: ' + str(rem["rimedio"]))
            if rem.get("esempio"):
                pdf.set_font('Courier', '', 8); pdf.set_text_color(40, 40, 40)
                _mc(pdf, 4, _codice(rem["esempio"]), wrap="WORD")
            pdf.set_text_color(0, 0, 0)

        pdf.ln(2); pdf.set_draw_color(226, 232, 240)
        pdf.line(15, pdf.get_y(), 195, pdf.get_y()); pdf.ln(4)

    out = pdf.output(dest='S')
    return out.encode('latin-1') if isinstance(out, str) else bytes(out)
