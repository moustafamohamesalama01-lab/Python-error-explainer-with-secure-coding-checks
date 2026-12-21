"""Tiene il conto di cosa sai già e cosa no, solo sul tuo computer.

Il file dei progressi è piccolo e leggibile (JSON). Se non si riesce a scriverlo,
lo strumento funziona lo stesso: i progressi sono un di più.
"""

import json
import os
import tempfile

from lingua import regole, t
from regole_sicurezza import REGOLE

NOME_FILE = ".spiega_errore_progressi.json"
MASSIMO = 10**9  # numeri più grandi sono sicuramente un file rovinato


def percorso():
    """Dove salviamo i progressi (si può cambiare con SPIEGA_ERRORE_PROGRESSI)."""
    scelto = os.environ.get("SPIEGA_ERRORE_PROGRESSI")
    if scelto:
        return scelto
    return os.path.join(os.path.expanduser("~"), NOME_FILE)


def carica():
    """Legge i progressi. Se il file manca o è rovinato, riparte da zero."""
    try:
        with open(percorso(), encoding="utf-8") as f:
            grezzi = json.load(f)
    except (OSError, ValueError, RecursionError, MemoryError):
        return {}
    if not isinstance(grezzi, dict):
        return {}
    dati = {}
    for argomento, voce in grezzi.items():
        if not isinstance(voce, dict):
            continue
        giuste, sbagliate = voce.get("giuste", 0), voce.get("sbagliate", 0)
        if type(giuste) is int and type(sbagliate) is int and 0 <= giuste <= MASSIMO and 0 <= sbagliate <= MASSIMO:
            dati[str(argomento)] = {"giuste": giuste, "sbagliate": sbagliate}
    return dati


def salva(dati):
    """Scrive i progressi. Restituisce False se non ci riesce."""
    nome = percorso()
    provvisorio = None
    try:
        # Un nome provvisorio unico: due programmi aperti insieme non si pestano i piedi.
        descrittore, provvisorio = tempfile.mkstemp(
            dir=os.path.dirname(os.path.abspath(nome)), prefix=".progressi-", suffix=".tmp"
        )
        with os.fdopen(descrittore, "w", encoding="utf-8") as f:
            json.dump(dati, f, indent=2, sort_keys=True)
        os.replace(provvisorio, nome)
        return True
    except (OSError, ValueError):
        if provvisorio is not None:
            try:
                os.remove(provvisorio)
            except OSError:
                pass
        return False


def registra(argomento, giusto):
    """Aggiunge una risposta giusta o sbagliata a un argomento."""
    dati = carica()
    voce = dati.setdefault(argomento, {"giuste": 0, "sbagliate": 0})
    voce["giuste" if giusto else "sbagliate"] += 1
    return salva(dati)


def da_ripassare(argomento):
    """Quante volte hai sbagliato più di quante volte hai indovinato."""
    voce = carica().get(argomento)
    if voce is None:
        return 0
    return max(0, voce["sbagliate"] - voce["giuste"])


def testo_progressi():
    """Il riepilogo da mostrare con --progressi."""
    dati = carica()
    if not dati:
        return t("Ancora nessun progresso. Prova --quiz oppure --impara nome_file.py.", "No progress yet. Try --quiz or --impara file.py.")
    righe = [t("I tuoi progressi (solo sul tuo computer):", "Your progress (on your computer only):"), ""]
    ordinati = sorted(dati.items(), key=lambda x: (-(x[1]["sbagliate"] - x[1]["giuste"]), x[0]))
    for argomento, voce in ordinati:
        totale = voce["giuste"] + voce["sbagliate"]
        nome = argomento
        if argomento in REGOLE:
            nome = f"{argomento} ({regole()[argomento]['titolo']})"
        righe.append(t(f"  {nome}: risposte giuste {voce['giuste']} su {totale}", f"  {nome}: {voce['giuste']} correct of {totale}"))
    da_fare = [a for a, v in ordinati if v["sbagliate"] > v["giuste"]]
    righe.append("")
    if da_fare:
        righe.append(t("Da ripassare: ", "To review: ") + ", ".join(da_fare[:5]))
    else:
        righe.append(t("Non hai nulla di arretrato. Continua così.", "Nothing to catch up on. Keep going."))
    return "\n".join(righe)
