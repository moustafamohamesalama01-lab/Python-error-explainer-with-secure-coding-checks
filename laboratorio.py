"""Il bug invisibile: un programma che finisce senza errori ma sbaglia il risultato.

Usa solo dati inventati e calcoli scritti qui: non esegue file e non salva niente.
"""

from lingua import t


def media_sbagliata(voti):
    return sum(voti) / 2


def media_giusta(voti):
    return sum(voti) / len(voti)


def lab_media(leggi=input, scrivi=print):
    """Mostra un caso che sembra giusto, chiede una previsione, poi lo smentisce."""
    scrivi(t("Scopo: calcolare la media di una lista (non vuota) di voti.",
             "Goal: compute the average of a (non-empty) list of marks."))
    scrivi("\n    voti = [6, 8]\n    print(sum(voti) / 2)\n")
    scrivi(t(f"Stampa {media_sbagliata([6, 8]):g}. La media di 6 e 8 è {media_giusta([6, 8]):g}.",
             f"It prints {media_sbagliata([6, 8]):g}. The average of 6 and 8 is {media_giusta([6, 8]):g}."))
    scrivi(t("Ora aggiungiamo un 10: voti = [6, 8, 10]", "Now we add a 10: voti = [6, 8, 10]"))
    try:
        risposta = leggi(t("Cosa stamperà il programma? (Invio per uscire): ",
                           "What will the program print? (Enter to quit): ")).strip()
    except (EOFError, KeyboardInterrupt, RuntimeError):
        scrivi("")
        return 0
    if not risposta:
        return 0

    voti = [6, 8, 10]
    ottenuto, atteso = media_sbagliata(voti), media_giusta(voti)
    try:
        previsto = float(risposta.replace(",", "."))
    except ValueError:
        previsto = None
    if previsto == ottenuto:
        scrivi(t("Previsione giusta.", "Your prediction is right."))
    else:
        scrivi(t("Non proprio.", "Not quite."))
    scrivi(t(f"Il programma stampa {ottenuto:g}, ma la media è {atteso:g}.",
             f"The program prints {ottenuto:g}, but the average is {atteso:g}."))
    scrivi(t("Python non segnala errori: divide per 2 anche se i voti sono 3.\n"
             "Con due voti sembrava giusto solo perché erano proprio due.",
             "Python reports no error: it divides by 2 even with 3 marks.\n"
             "With two marks it looked right only because there were two."))
    scegli_correzione(leggi, scrivi)
    return 0


# Le tre correzioni proposte: (testo, divisore).
CORREZIONI = (
    ("sum(voti) / 2", lambda voti: 2),
    ("sum(voti) / 3", lambda voti: 3),
    ("sum(voti) / len(voti)", len),
)
CASI = ([6, 8, 10], [6, 8, 10, 4])


def primo_caso_che_smentisce(divisore):
    """(voti, ottenuto, atteso) del primo caso sbagliato, oppure None."""
    for voti in CASI:
        ottenuto = sum(voti) / divisore(voti)
        if ottenuto != media_giusta(voti):
            return voti, ottenuto, media_giusta(voti)
    return None


def scegli_correzione(leggi, scrivi):
    """Lo studente sceglie una correzione e la vede alla prova, finché regge o esce."""
    scrivi(t("\nQuale correzione funziona sempre?", "\nWhich fix always works?"))
    for numero, (testo, _) in enumerate(CORREZIONI, start=1):
        scrivi(f"  {numero}) {testo}")
    for _tentativo in range(6):
        try:
            risposta = leggi(t("Numero (Invio per uscire): ", "Number (Enter to quit): ")).strip()
        except (EOFError, KeyboardInterrupt, RuntimeError):
            scrivi("")
            return
        if not risposta:
            return
        if risposta not in ("1", "2", "3"):
            scrivi(t("Scrivi 1, 2 o 3.", "Type 1, 2 or 3."))
            continue
        smentita = primo_caso_che_smentisce(CORREZIONI[int(risposta) - 1][1])
        if smentita is None:
            scrivi(t("Regge in tutti i casi provati: divide per il numero dei voti.\n"
                     "Le prove coprono solo i casi provati; la lista non deve essere vuota.",
                     "It holds in every case tried: it divides by the number of marks.\n"
                     "Tests only cover the cases tried; the list must not be empty."))
            return
        voti, ottenuto, atteso = smentita
        scrivi(t(f"Con {voti} stampa {ottenuto:.3g}, ma la media è {atteso:g}. Riprova.",
                 f"With {voti} it prints {ottenuto:.3g}, but the average is {atteso:g}. Try again."))


def lab_intento(leggi=input, scrivi=print):
    """print(voto + 1): prima si sceglie cosa si voleva, poi si vede la correzione."""
    scrivi("    voto = input()\n    print(voto + 1)\n")
    try:
        voto = leggi(t("Scrivi un voto, per esempio 7 (Invio per uscire): ",
                       "Type a mark, for example 7 (Enter to quit): "))
        if not voto:
            return 0
        scrivi(t(f"TypeError: voto è un testo (str) che vale {voto!r}, 1 è un numero (int).",
                 f"TypeError: voto is text (str) with value {voto!r}, 1 is a number (int)."))
        scrivi(t("Che cosa volevi ottenere?\n  1) una somma tra numeri\n  2) i due testi uniti",
                 "What did you want?\n  1) a sum of numbers\n  2) the two texts joined"))
        scelta = leggi(t("Numero (Invio per uscire): ", "Number (Enter to quit): ")).strip()
    except (EOFError, KeyboardInterrupt, RuntimeError):
        scrivi("")
        return 0
    if scelta == "1":
        try:
            somma = int(voto) + 1
        except ValueError:
            scrivi(t(f"print(int(voto) + 1) funziona solo con un numero intero: {voto!r} non lo è.",
                     f"print(int(voto) + 1) only works with a whole number: {voto!r} is not one."))
        else:
            scrivi(f"print(int(voto) + 1)  ->  {somma}")
    elif scelta == "2":
        unito = voto + "1"
        scrivi(f"print(voto + \"1\")  ->  {unito}")
    return 0
