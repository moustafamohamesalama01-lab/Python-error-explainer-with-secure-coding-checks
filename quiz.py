"""Un quiz per imparare: errori di Python e sicurezza.

Le risposte giuste non sono inventate: per gli errori ogni esempio viene davvero
eseguito nei test, per la sicurezza si usano gli esempi delle regole.
"""

import random

import progressi
from lingua import regole, spiegazioni, t
from errori import SPIEGAZIONI
from regole_sicurezza import REGOLE

# (nome dell'errore, codice che lo provoca). Ogni riga è controllata dai test.
ESEMPI_ERRORI = [
    ("NameError", "print(totale)"),
    ("SyntaxError", "if x == 1\n    print('uno')"),
    ("IndentationError", "def saluta():\nprint('ciao')"),
    ("TypeError", "print('Ho ' + 5 + ' anni')"),
    ("IndexError", "lista = [1, 2, 3]\nprint(lista[3])"),
    ("ValueError", "numero = int('ciao')"),
    ("KeyError", "voti = {'storia': 8}\nprint(voti['latino'])"),
    ("AttributeError", "testo = 'ciao'\ntesto.aggiungi('!')"),
    ("ModuleNotFoundError", "import modulo_che_non_esiste"),
    ("FileNotFoundError", "open('file_che_non_esiste.txt')"),
    ("ZeroDivisionError", "print(10 / 0)"),
    ("UnboundLocalError", "x = 10\ndef f():\n    x = x + 1\nf()"),
    ("ImportError", "from math import radice"),
]


def _chiedi(leggi, scrivi, quante):
    """Chiede un numero da 1 a quante. Restituisce None se l'utente vuole uscire."""
    while True:
        try:
            risposta = leggi(t(f"Scrivi un numero da 1 a {quante} (Invio per uscire): ", f"Type a number from 1 to {quante} (Enter to quit): "))
        except (EOFError, KeyboardInterrupt, RuntimeError):
            scrivi("")
            return None
        risposta = risposta.strip()
        if risposta == "":
            return None
        if risposta.isdecimal() and 1 <= int(risposta) <= quante:
            return int(risposta)


def scegli_adattivo(rng, argomenti):
    """Gli argomenti sbagliati più spesso escono più spesso (ma non sempre)."""
    pesi = [1 + 2 * min(progressi.da_ripassare(a), 3) for a in argomenti]
    if len(set(pesi)) == 1:
        return rng.choice(argomenti)
    return rng.choices(argomenti, weights=pesi)[0]


def domanda_errore(rng, leggi, scrivi):
    """Mostra un codice e chiede che errore dà. Restituisce (argomento, giusto) o None."""
    esempi = dict(ESEMPI_ERRORI)
    giusto = scegli_adattivo(rng, list(esempi))
    codice = esempi[giusto]
    altri = [nome for nome, _ in ESEMPI_ERRORI if nome != giusto]
    if giusto == "IndentationError":
        altri.remove("SyntaxError")  # IndentationError è un tipo di SyntaxError: sarebbe ambiguo
    scelte = rng.sample(altri, 3) + [giusto]
    rng.shuffle(scelte)
    scrivi(t("Che errore dà Python con questo codice?\n", "Which error does Python raise with this code?\n"))
    scrivi(_rientra(codice))
    scrivi("")
    for numero, nome in enumerate(scelte, start=1):
        scrivi(f"  {numero}) {nome}")
    scelta = _chiedi(leggi, scrivi, len(scelte))
    if scelta is None:
        return None
    esito = scelte[scelta - 1] == giusto
    scrivi(t("Giusto!", "Correct!") if esito else t(f"No: l'errore è {giusto}.", f"No: the error is {giusto}."))
    scrivi(spiegazioni()[giusto]["cosa"])
    return giusto, esito


def domanda_sicurezza(rng, leggi, scrivi):
    """Mostra due codici e chiede quale è insicuro. Restituisce (argomento, giusto) o None."""
    codice = scegli_adattivo(rng, sorted(REGOLE))
    regola = regole()[codice]
    versioni = [(regola["sbagliato"], True), (regola["giusto"], False)]
    rng.shuffle(versioni)
    scrivi(t("Quale di questi due codici è insicuro?\n", "Which of these two snippets is unsafe?\n"))
    for lettera, (testo, _) in zip("12", versioni):
        scrivi(t(f"Codice {lettera}:", f"Snippet {lettera}:"))
        scrivi(_rientra(testo))
        scrivi("")
    scelta = _chiedi(leggi, scrivi, 2)
    if scelta is None:
        return None
    esito = versioni[scelta - 1][1]
    numero_giusto = 1 if versioni[0][1] else 2
    scrivi(t("Giusto!", "Correct!") if esito else t(f"No: quello insicuro è il codice {numero_giusto}.", f"No: the unsafe one is snippet {numero_giusto}."))
    scrivi(f"{regola['titolo']} ({regola['cwe']}). {regola['cosa']}")
    return codice, esito


def _rientra(testo):
    return "\n".join("    " + riga for riga in testo.split("\n"))


def esegui_quiz(domande=6, rng=None, leggi=input, scrivi=print):
    """Fa il quiz: metà domande sugli errori, metà sulla sicurezza."""
    rng = rng or random.Random()
    giuste = fatte = 0
    for numero in range(domande):
        scrivi(t(f"--- Domanda {numero + 1} di {domande} ---", f"--- Question {numero + 1} of {domande} ---"))
        funzione = domanda_errore if numero % 2 == 0 else domanda_sicurezza
        risultato = funzione(rng, leggi, scrivi)
        if risultato is None:
            break
        argomento, esito = risultato
        progressi.registra(argomento, esito)
        fatte += 1
        giuste += esito
        scrivi("")
    if fatte:
        scrivi(t(f"Risposte giuste: {giuste} su {fatte}.", f"Correct answers: {giuste} of {fatte}."))
        scrivi(t("Con --progressi vedi cosa ripassare.", "Use --progressi to see what to review."))
    else:
        scrivi(t("Quiz interrotto.", "Quiz stopped."))
    return giuste, fatte
