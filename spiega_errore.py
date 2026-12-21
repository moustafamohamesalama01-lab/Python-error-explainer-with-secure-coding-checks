"""spiega-errore: ti aiuta a capire gli errori e a scrivere codice più sicuro.

Uso:
    python spiega_errore.py nome_file.py              esegue il file e spiega l'errore
    python spiega_errore.py --limiti nome_file.py     come sopra, con limiti di tempo e memoria
    python spiega_errore.py --sicurezza nome_file.py  controlla la sicurezza SENZA eseguire
    python spiega_errore.py --regole                  elenco delle regole di sicurezza
    python spiega_errore.py --spiega SEC001           spiega una regola
    python spiega_errore.py --impara nome_file.py     come sopra, ma prima provi a capire tu
    python spiega_errore.py --lab media               un bug senza errori di Python
    python spiega_errore.py --trova-bug               scegli i voti che rivelano il bug
    python spiega_errore.py --intento                 8 oppure "71"? scegli cosa volevi
    python spiega_errore.py --quiz                    quiz su errori e sicurezza
    python spiega_errore.py --progressi               cosa sai già e cosa ripassare
"""

import locale
import os
import re
import signal
import subprocess
import sys
import tempfile

# Così funziona anche con python -I e da qualsiasi cartella.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lingua import spiegazioni, t
import laboratorio
import limiti
import progressi
import quiz
import sicurezza

# Una riga come "NameError: ..." o "KeyboardInterrupt", senza spazi all'inizio.
RIGA_ECCEZIONE = re.compile(r"^[A-Za-z_][\w.]*(Error|Exception|Exit|Interrupt|Group)\b")

# Codici di uscita di un programma fermato con Ctrl+C (Linux/Mac, shell, Windows).
CODICI_CTRL_C = (-signal.SIGINT, 130, 3221225786)


def decodifica(dati):
    """Trasforma i byte dell'errore in testo, anche su Windows."""
    try:
        return dati.decode("utf-8")
    except UnicodeDecodeError:
        codifica = locale.getpreferredencoding(False) or "utf-8"
        return dati.decode(codifica, errors="replace")


def esegui(nome_file, limitato=False):
    """Esegue il file. Restituisce (codice_di_uscita, testo_degli_errori).

    L'output normale del programma e le sue domande (input) restano visibili
    come sempre: catturiamo solo i messaggi di errore, su un file temporaneo
    (così non ci si blocca se il programma lascia processi attivi in secondo piano).
    """
    with tempfile.TemporaryFile() as file_errori:
        # Con Ctrl+C si ferma il programma dell'utente, non questo strumento.
        try:
            vecchio = signal.signal(signal.SIGINT, lambda segnale, quadro: None)
        except ValueError:  # non siamo nel thread principale
            vecchio = None
        try:
            comando = [sys.executable, nome_file]
            if limitato:
                risultato = limiti.esegui_limitato(comando, stderr=file_errori)
            else:
                risultato = subprocess.run(comando, stderr=file_errori)
        finally:
            if vecchio is not None:
                signal.signal(signal.SIGINT, vecchio)
        file_errori.seek(0)
        return risultato.returncode, decodifica(file_errori.read())


def leggi_errore(errore):
    """Cerca nel testo dell'errore la riga dell'eccezione.

    Restituisce (tipo, riga_completa), oppure None se non la trova.
    """
    for riga in reversed(errore.strip().splitlines()):
        riga = re.sub(r"^\s*\|\s", "", riga)  # gli ExceptionGroup scrivono "  | Errore: ..."
        if RIGA_ECCEZIONE.match(riga):
            # Togliamo il "Did you mean" che Python aggiunge da solo.
            riga = riga.split(". Did you mean")[0]
            return riga.split(":")[0], riga
    return None


def testo_spiegazione(tipo):
    """Restituisce il testo da mostrare, oppure None se l'errore è sconosciuto."""
    if tipo not in spiegazioni():
        return None
    info = spiegazioni()[tipo]
    righe = [info["cosa"], t("Se intendevi:", "If you meant:")]
    for numero, opzione in enumerate(info["opzioni"], start=1):
        righe.append(f"  {numero}) {opzione['se']}")
    return "\n".join(righe)


def scegli(tipo):
    """Fa scegliere un'opzione e mostra come si risolve."""
    opzioni = spiegazioni()[tipo]["opzioni"]
    while True:
        try:
            risposta = input(t("Qual è il tuo caso? Scrivi il numero (Invio per uscire): ", "Which is your case? Type the number (Enter to quit): "))
        except (EOFError, KeyboardInterrupt, RuntimeError):
            print()
            return
        if risposta == "":
            return
        if risposta.isdecimal() and 1 <= int(risposta) <= len(opzioni):
            print(t("Come si risolve:", "How to fix it:"), opzioni[int(risposta) - 1]["come"])
            return
        print(t(f"Scrivi un numero da 1 a {len(opzioni)}.", f"Type a number from 1 to {len(opzioni)}."))


def controlla_sicurezza(nome_file):
    """Analizza il file senza eseguirlo e mostra i problemi di sicurezza."""
    try:
        problemi = sicurezza.analizza_file(nome_file)
    except FileNotFoundError:
        print(t(f"Non trovo il file: {nome_file}", f"File not found: {nome_file}"))
        return 1
    except OSError:
        print(t(f"Non riesco ad aprire: {nome_file}", f"Cannot open: {nome_file}"))
        print(t("Controlla che sia un file e che tu abbia il permesso di leggerlo.", "Check that it is a file and that you may read it."))
        return 1
    except (UnicodeDecodeError, ValueError, LookupError):
        print(t("Non riesco a leggere il file: non sembra un file di testo Python.", "Cannot read the file: it does not look like a Python text file."))
        return 1
    except SyntaxError as errore:
        if errore.lineno is None:
            print(t("Non riesco a leggere il file: non sembra un file di testo Python.", "Cannot read the file: it does not look like a Python text file."))
            return 1
        print(t(f"Non riesco a controllarlo: errore di sintassi alla riga {errore.lineno}.", f"Cannot check it: syntax error on line {errore.lineno}."))
        print(t("Correggi prima l'errore, poi riprova.", "Fix the error first, then try again."))
        return 1
    except (RecursionError, MemoryError):
        print(t("Il file è troppo complesso per essere controllato.", "The file is too complex to check."))
        return 1

    if not problemi:
        print(t("Nessun problema di sicurezza trovato tra quelli che conosco.", "No security problem found among the ones I know."))
        print(t("Attenzione: questo non vuol dire che il codice sia sicuro al 100%.", "Note: this does not mean the code is 100% safe."))
        return 0

    if len(problemi) == 1:
        print(t("Trovato 1 problema di sicurezza.\n", "Found 1 security problem.\n"))
    else:
        print(t(f"Trovati {len(problemi)} problemi di sicurezza.\n", f"Found {len(problemi)} security problems.\n"))
    for problema in problemi:
        print(sicurezza.testo_problema(problema))
        sicurezza.scegli_opzione(problema)
        print()
    return 2


def codice_di_uscita(codice):
    """Su Windows un programma che crasha può dare numeri enormi: sys.exit vuole 0-255."""
    return codice if 0 <= codice <= 255 else 1


def spiega_esecuzione(nome_file, impara=False, limitato=False):
    """Esegue il file e, se c'è un errore, lo spiega.

    Con impara=True prima chiede all'utente di provare a capire da solo.
    """
    try:
        codice, errore = esegui(nome_file, limitato)
    except limiti.TempoScaduto:
        print(t(f"Fermato: il programma ha superato {limiti.SECONDI} secondi.", f"Stopped: the program ran for more than {limiti.SECONDI} seconds."))
        return 124
    except OSError:
        if not limitato:
            raise
        print(t("Non riesco ad applicare i limiti: il programma NON è stato eseguito.", "Cannot apply the limits: the program was NOT run."))
        return 1
    except KeyboardInterrupt:
        print(t("\nInterrotto.", "\nInterrupted."))
        return 130

    if codice == 0:
        if errore.strip():
            sys.stderr.write(errore)
        print(t("Nessun errore. Il programma è andato bene.", "No error. The program ran fine."))
        print(t("Attenzione: non ho controllato se il risultato è quello che volevi.",
                "Note: I did not check that the result is what you wanted."))
        return 0

    if codice in CODICI_CTRL_C:
        print(t("\nInterrotto.", "\nInterrupted."))
        return 130

    # Mostriamo sempre anche il messaggio originale di Python (riga e file dell'errore).
    if errore.strip():
        sys.stderr.write(errore if errore.endswith("\n") else errore + "\n")

    if codice < 0:  # fermato da un segnale (Linux/Mac)
        print(t(f"Il programma è stato fermato dal sistema (segnale {-codice}).", f"The system stopped the program (signal {-codice})."))
        return 128 - codice

    trovato = leggi_errore(errore)
    if trovato is None:
        print(t(f"Il programma si è fermato (codice {codice}), ma non vedo un errore di Python.", f"The program stopped (code {codice}), but I see no Python error."))
        return codice_di_uscita(codice)

    tipo, riga = trovato
    print(t("Errore trovato:", "Error found:"), riga)

    testo = testo_spiegazione(tipo)
    if testo is None:
        print(t("Questo errore non lo conosco ancora.", "I do not know this error yet."))
        return codice_di_uscita(codice)

    if impara:
        prova_prima(tipo)
    print(testo)
    scegli(tipo)
    if impara:
        valuta(tipo)
    return codice_di_uscita(codice)


def prova_prima(tipo):
    """Prima di mostrare la spiegazione, chiede all'utente di provare a capire."""
    print()
    print(t("Prima di leggere la spiegazione, prova tu: cosa pensi che voglia dire?", "Before reading the explanation, try: what do you think it means?"))
    try:
        input(t("Pensaci un momento, poi premi Invio: ", "Think for a moment, then press Enter: "))
    except (EOFError, KeyboardInterrupt, RuntimeError):
        print()
    print()


def valuta(tipo):
    """Chiede all'utente se aveva capito giusto, e tiene il conto."""
    try:
        risposta = input(t("Avevi capito giusto prima di leggere? (s/n, Invio per saltare): ", "Did you get it right before reading? (y/n, Enter to skip): "))
    except (EOFError, KeyboardInterrupt, RuntimeError):
        print()
        return
    risposta = risposta.strip().lower()
    if risposta not in ("s", "n", "y"):
        return
    progressi.registra(tipo, risposta != "n")
    arretrati = progressi.da_ripassare(tipo)
    if arretrati >= 2:
        print(t(f"{tipo} ti è sfuggito più volte di quante volte l'hai capito. Prova --quiz per esercitarti.", f"You missed {tipo} more often than you got it. Try --quiz to practise."))


def uso():
    print("Uso:")
    print("  python spiega_errore.py nome_file.py")
    print("  python spiega_errore.py --limiti nome_file.py")
    print("  python spiega_errore.py --sicurezza nome_file.py")
    print("  python spiega_errore.py --regole")
    print("  python spiega_errore.py --spiega SEC001")
    print("  python spiega_errore.py --impara nome_file.py")
    print("  python spiega_errore.py --quiz")
    print("  python spiega_errore.py --lab media")
    print("  python spiega_errore.py --trova-bug")
    print("  python spiega_errore.py --intento")
    print("  python spiega_errore.py --progressi")
    print("  python spiega_errore.py --en ...   (English: put --en first)")


def main():
    # Su Windows la console può non conoscere certi simboli: meglio un "?" che un crash.
    for flusso in (sys.stdout, sys.stderr):
        if hasattr(flusso, "reconfigure"):
            flusso.reconfigure(errors="replace")

    argomenti = sys.argv[1:]
    if "--en" in argomenti[:1]:
        os.environ["SPIEGA_ERRORE_LANG"] = "en"
        argomenti = argomenti[1:]

    if len(argomenti) == 2 and argomenti[0] == "--sicurezza":
        sys.exit(controlla_sicurezza(argomenti[1]))

    if len(argomenti) == 2 and argomenti[0] == "--impara":
        sys.exit(spiega_esecuzione(argomenti[1], impara=True))

    if len(argomenti) == 2 and argomenti[0] == "--limiti":
        sys.exit(spiega_esecuzione(argomenti[1], limitato=True))

    if argomenti == ["--lab", "media"]:
        sys.exit(laboratorio.lab_media())

    if argomenti == ["--trova-bug"]:
        sys.exit(laboratorio.trova_bug())

    if argomenti == ["--intento"]:
        sys.exit(laboratorio.lab_intento())

    if argomenti == ["--quiz"]:
        quiz.esegui_quiz()
        return

    if argomenti == ["--progressi"]:
        print(progressi.testo_progressi())
        return

    if argomenti == ["--regole"]:
        print(sicurezza.elenco_regole())
        return

    if len(argomenti) == 2 and argomenti[0] == "--spiega":
        testo = sicurezza.testo_regola(argomenti[1])
        if testo is None:
            print(t("Non conosco questa regola. Con --regole vedi l'elenco.", "I do not know this rule. Use --regole to see the list."))
            sys.exit(1)
        print(testo)
        return

    # Un solo argomento, che deve essere un file (non un'opzione).
    if len(argomenti) != 1 or argomenti[0].startswith("-"):
        uso()
        return

    sys.exit(spiega_esecuzione(argomenti[0]))


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        # Succede con "| head": l'altro programma ha chiuso. Usciamo in silenzio.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(1)
