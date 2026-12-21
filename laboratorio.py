"""Il bug invisibile: un programma che finisce senza errori ma sbaglia il risultato.

Usa esempi o voti inseriti da chi studia. Non esegue file e non salva niente.
"""

import math

from lingua import t


def media_sbagliata(voti):
    return sum(voti) / 2


def media_giusta(voti):
    return sum(voti) / len(voti)


def trova_bug(leggi=input, scrivi=print):
    """Lascia scegliere i voti che mostrano l'errore nel calcolo della media."""
    scrivi(t("Trova tu il bug! Scegli dei voti per cui questa riga sbaglia la media.",
             "Find the bug! Choose marks that make this line give the wrong average."))
    scrivi("    print(sum(voti) / 2)")
    while True:
        try:
            riga = leggi(t("Voti separati da spazi, per esempio 6 8 (Invio per uscire): ",
                           "Marks separated by spaces, e.g. 6 8 (Enter to quit): "))
        except (EOFError, KeyboardInterrupt, RuntimeError):
            scrivi("")
            return 0
        parti = riga.split()
        if not parti:
            return 0
        try:
            voti = [float(parte.replace(",", ".")) for parte in parti]
        except ValueError:
            scrivi(t("Scrivi solo numeri separati da spazi. Puoi usare 7,5 oppure 7.5.",
                     "Use only numbers separated by spaces. You can write 7.5 or 7,5."))
            continue
        totale = sum(voti)
        if not math.isfinite(totale):
            scrivi(t("Non riesco a calcolare la somma. Riprova con voti come 6 o 7,5.",
                     "I can't calculate the sum. Try marks like 6 or 7.5."))
            continue
        ottenuto, giusto = media_sbagliata(voti), media_giusta(voti)
        scrivi(t(f"Risultato ottenuto: {ottenuto:.12g}", f"Actual result: {ottenuto:.12g}"))
        scrivi(t(f"Risultato giusto: {giusto:.12g}", f"Correct result: {giusto:.12g}"))
        if ottenuto != giusto:
            scrivi(t("Hai trovato il bug! Il codice divide sempre per 2.\n"
                     f"Per la media dividi la somma per il numero di voti. Qui len(voti) vale {len(voti)}.",
                     "You found the bug! The code always divides by 2.\n"
                     f"For the average, divide the sum by the number of marks. Here len(voti) is {len(voti)}."))
            return 0
        if totale == 0:
            scrivi(t("I risultati coincidono. Prova con voti che diano una somma diversa da zero.",
                     "The results match. Try marks that add up to something other than zero."))
        else:
            scrivi(t("I risultati coincidono. Prova a cambiare il numero di voti.",
                     "The results match. Try changing the number of marks."))


def lab_media(leggi=input, scrivi=print):
    """Mostra un caso che sembra giusto, chiede una previsione, poi lo smentisce."""
    scrivi(t("Scopo: calcolare la media di una lista (non vuota) di voti.",
             "Goal: compute the average of a (non-empty) list of marks."))
    scrivi("\n    voti = [6, 8]\n    print(sum(voti) / 2)\n")
    scrivi(t(f"Stampa {media_sbagliata([6, 8])}. La media di 6 e 8 è {media_giusta([6, 8]):g}.",
             f"It prints {media_sbagliata([6, 8])}. The average of 6 and 8 is {media_giusta([6, 8]):g}."))
    scrivi(t("Ora aggiungiamo un 10: voti = [6, 8, 10]", "Now we add a 10: voti = [6, 8, 10]"))
    try:
        risposta = leggi(t("La riga con print resta uguale. Che numero stamperà? (Invio per uscire): ",
                           "The print line stays the same. What number will it print? (Enter to quit): ")).strip()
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
    elif previsto == atteso:
        scrivi(t("Hai calcolato la media giusta! Guarda però il divisore nel codice.",
                 "You found the right average! Now check the divisor in the code."))
    else:
        scrivi(t("Seguiamo il calcolo passo per passo.", "Let's work through the calculation."))
    totale = sum(voti)
    scrivi(t(f"Il programma calcola {totale} / 2 e stampa {ottenuto}.\n"
             f"I voti sono {len(voti)}. La media è {totale} / {len(voti)} = {atteso}.",
             f"The program calculates {totale} / 2 and prints {ottenuto}.\n"
             f"There are {len(voti)} marks. The average is {totale} / {len(voti)} = {atteso}."))
    scrivi(t("Python esegue / 2 senza errori anche quando cambia il numero di voti.",
             "Python still divides by 2 without an error when the number of marks changes."))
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
    scrivi(t("\nQuale formula funziona per qualsiasi lista non vuota di voti?",
             "\nWhich formula works for any non-empty list of marks?"))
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
            scrivi(t("Giusto! len(voti) conta i voti. Con tre voti dividi per 3, con quattro per 4.\n"
                     "Se la lista è vuota, divideresti per zero.",
                     "Correct! len(voti) counts the marks. With three marks you divide by 3, with four by 4.\n"
                     "An empty list would make you divide by zero."))
            return
        voti, ottenuto, atteso = smentita
        scrivi(t(f"Con {voti} ottieni {ottenuto}. I voti sono {len(voti)} e la media è {atteso}.",
                 f"With {voti} you get {ottenuto}. There are {len(voti)} marks and the average is {atteso}."))


def lab_intento(leggi=input, scrivi=print):
    """print(voto + 1): prima si sceglie cosa si voleva, poi si vede la correzione."""
    scrivi("    voto = input()\n    print(voto + 1)\n")
    try:
        voto = leggi(t("Scrivi un voto, per esempio 7 (Invio per uscire): ",
                       "Type a mark, for example 7 (Enter to quit): "))
        if not voto:
            return 0
        scrivi(t(f"input() restituisce {voto!r} come testo (str), anche se digiti solo cifre.\n"
                 "TypeError: Python non può sommare un testo e il numero 1 (int).",
                 f"input() returns {voto!r} as text (str), even if you type only digits.\n"
                 "TypeError: Python cannot add text and the number 1 (int)."))
        scrivi(t("Che cosa volevi fare?\n  1) Aumentare il voto di uno\n  2) Aggiungere la cifra 1 in fondo",
                 "What did you mean to do?\n  1) Increase the mark by one\n  2) Append the digit 1"))
        scelta = leggi(t("Scegli 1 o 2 (Invio per uscire): ", "Choose 1 or 2 (Enter to quit): ")).strip()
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
            scrivi(t("int(voto) trasforma il testo in un numero intero. Ora + somma due numeri.",
                     "int(voto) converts the text to an integer. Now + adds two numbers."))
            scrivi(f"print(int(voto) + 1)  ->  {somma}")
    elif scelta == "2":
        unito = voto + "1"
        scrivi(t('Con le virgolette anche "1" è testo. Ora + unisce i due testi.',
                 'With quotes, "1" is text too. Now + joins the two strings.'))
        scrivi(f"print(voto + \"1\")  ->  {unito}")
    elif scelta:
        scrivi(t("Scelta non valida. Rilancia --intento e scrivi 1 per sommare o 2 per unire i testi.",
                 "Invalid choice. Run --intento again and type 1 to add or 2 to join the text."))
    return 0
