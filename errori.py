"""Le spiegazioni degli errori di Python.

Per ogni errore: cosa significa, e una lista di opzioni.
Ogni opzione ha due parti: "se" (quando ti riguarda) e "come" (cosa fare).
"""

SPIEGAZIONI = {
    "NameError": {
        "cosa": "Stai usando un nome (variabile o funzione) che Python non conosce.",
        "opzioni": [
            {
                "se": "Hai sbagliato a scrivere il nome.",
                "come": "Controlla maiuscole e minuscole. 'Nome' e 'nome' sono diversi.",
            },
            {
                "se": "La variabile non esiste ancora.",
                "come": "Crea la variabile prima di usarla, per esempio: nome = 'Ali'",
            },
            {
                "se": "È una funzione di un modulo.",
                "come": "Ti manca un import in cima al file, per esempio: import math",
            },
        ],
    },
    "SyntaxError": {
        "cosa": "Python non capisce come hai scritto la riga. Guarda anche la riga sopra: l'errore a volte è lì.",
        "opzioni": [
            {
                "se": "È un if, for, while o def.",
                "come": "Metti i due punti a fine riga: if x == 1:",
            },
            {
                "se": "Ci sono parentesi o virgolette.",
                "come": "Controlla che ogni parentesi e ogni virgoletta sia chiusa.",
            },
            {
                "se": "Mancano una virgola o un operatore tra due pezzi, per esempio print(\"Ciao\" nome).",
                "come": "Aggiungi quello che manca: una virgola print(\"Ciao\", nome) oppure un + tra testi.",
            },
            {
                "se": "Hai usato '=' dentro un if.",
                "come": "Per confrontare si usa '==': if x == 1:",
            },
        ],
    },
    "IndentationError": {
        "cosa": "Gli spazi all'inizio della riga non sono corretti.",
        "opzioni": [
            {
                "se": "Sei dentro un if, for o def.",
                "come": "La riga deve avere 4 spazi in più della riga sopra.",
            },
            {
                "se": "Hai mischiato Tab e spazi.",
                "come": "Usa solo uno dei due. In Visual Studio Code: premi Ctrl+Maiusc+P, scrivi 'Converti rientri in spazi' (in inglese: Convert Indentation to Spaces) e scegli 4. Se Python dice TabError, è lo stesso problema.",
            },
        ],
    },
    "TypeError": {
        "cosa": "Stai usando un valore del tipo sbagliato, oppure chiami una funzione con gli argomenti sbagliati.",
        "opzioni": [
            {
                "se": "Unisci un numero e un testo.",
                "come": "Converti con str() o int(): 'Ho ' + str(5) + ' anni'",
            },
            {
                "se": "Il numero viene da input() e ci fai un calcolo.",
                "come": "input() dà sempre un testo. Convertilo subito: eta = int(input('Età: '))",
            },
            {
                "se": "Python dice che mancano o ci sono troppi argomenti.",
                "come": "Conta i parametri nella def e gli argomenti nella chiamata: devono essere gli stessi.",
            },
            {
                "se": "Usi un'operazione su un tipo che non la supporta (per esempio len(5) o 'a' - 1).",
                "come": "Controlla il tipo del valore con type(valore). len() vuole un testo o una lista, '-' vuole due numeri.",
            },
        ],
    },
    "IndexError": {
        "cosa": "Stai chiedendo una posizione che nella lista non esiste.",
        "opzioni": [
            {
                "se": "Parti da 1.",
                "come": "In Python si parte da 0. Il primo elemento è lista[0].",
            },
            {
                "se": "Vuoi l'ultimo elemento.",
                "come": "Usa lista[-1], oppure lista[len(lista) - 1]. Funziona solo se la lista non è vuota.",
            },
            {
                "se": "Sei in un ciclo for con range().",
                "come": "Gli indici validi vanno da 0 a len(lista) - 1: scrivi range(len(lista)), non range(len(lista) + 1).",
            },
            {
                "se": "La lista potrebbe essere vuota.",
                "come": "Controlla prima: if len(lista) > 0:",
            },
        ],
    },
    "ValueError": {
        "cosa": "Il valore ha il tipo giusto, ma il contenuto non va bene.",
        "opzioni": [
            {
                "se": "Usi int() o float() su un testo.",
                "come": "L'utente deve scrivere un numero. Gestisci l'errore invece di indovinare: try: n = int(testo) e poi except ValueError: print('Scrivi un numero'). Non usare isdigit(): rifiuta numeri validi come -5 o 3.5.",
            },
            {
                "se": "Spacchetti una lista.",
                "come": "Controlla che gli elementi siano quanti ti aspetti.",
            },
        ],
    },
    "KeyError": {
        "cosa": "Stai cercando in un dizionario una chiave che non c'è.",
        "opzioni": [
            {
                "se": "Hai sbagliato a scrivere la chiave.",
                "come": "Controlla maiuscole e minuscole.",
            },
            {
                "se": "La chiave potrebbe mancare.",
                "come": "Usa .get(), che non dà errore ma restituisce None se manca: dizionario.get('chiave'). Meglio un valore di riserva: dizionario.get('chiave', 0)",
            },
        ],
    },
    "AttributeError": {
        "cosa": "Stai chiamando su un oggetto qualcosa che quell'oggetto non ha.",
        "opzioni": [
            {
                "se": "Hai sbagliato il nome del metodo.",
                "come": "Controlla come si scrive. Con dir(oggetto) vedi cosa ha.",
            },
            {
                "se": "Il valore è None.",
                "come": "La funzione prima non ha restituito niente. Controlla di aver scritto return.",
            },
        ],
    },
    "ModuleNotFoundError": {
        "cosa": "Python non trova il modulo che vuoi importare.",
        "opzioni": [
            {
                "se": "Hai sbagliato il nome.",
                "come": "Controlla come si scrive nell'import.",
            },
            {
                "se": "È un modulo esterno.",
                "come": "Installalo dal terminale: pip install nome_pacchetto. Il nome del pacchetto può essere diverso da quello nell'import (per esempio import cv2 si ottiene con pip install opencv-python): cercalo nella documentazione.",
            },
        ],
    },
    "FileNotFoundError": {
        "cosa": "Python non trova il file che vuoi aprire.",
        "opzioni": [
            {
                "se": "Hai sbagliato il nome.",
                "come": "Controlla come si scrive, estensione compresa.",
            },
            {
                "se": "Il file è in un'altra cartella.",
                "come": "Scrivi il percorso giusto, o apri la cartella giusta nel terminale.",
            },
        ],
    },
    "ZeroDivisionError": {
        "cosa": "Stai dividendo per zero.",
        "opzioni": [
            {
                "se": "Il divisore viene da un input.",
                "come": "Controlla prima: if divisore != 0:",
            },
            {
                "se": "Il divisore è una variabile che può valere 0, per esempio len(lista) di una lista vuota.",
                "come": "Controlla prima: if len(lista) > 0: media = somma / len(lista)",
            },
        ],
    },
    "UnboundLocalError": {
        "cosa": "Dentro una funzione usi una variabile prima di averle dato un valore. Python la considera locale alla funzione, anche se esiste una variabile con lo stesso nome fuori.",
        "opzioni": [
            {
                "se": "Vuoi usare il valore che la variabile ha fuori dalla funzione.",
                "come": "Passalo come parametro: def f(x): return x + 1",
            },
            {
                "se": "Vuoi modificare la variabile che sta fuori dalla funzione.",
                "come": "Scrivi global x come prima riga nella funzione, oppure meglio: restituisci il nuovo valore con return e assegnalo fuori.",
            },
        ],
    },
    "ImportError": {
        "cosa": "Il modulo esiste, ma dentro non c'è il nome che hai chiesto con from ... import ....",
        "opzioni": [
            {
                "se": "Hai sbagliato a scrivere il nome dopo import.",
                "come": "Controlla come si scrive. Con dir(modulo) vedi cosa contiene, per esempio dir(math).",
            },
            {
                "se": "Il file si chiama come un modulo di Python (per esempio random.py o math.py).",
                "come": "Rinomina il tuo file con un nome diverso e cancella la cartella __pycache__.",
            },
        ],
    },
    "EOFError": {
        "cosa": "Il programma ha chiamato input(), ma non c'era niente da leggere.",
        "opzioni": [
            {
                "se": "Hai lanciato il programma senza una tastiera, per esempio con un file di input vuoto.",
                "come": "Lancialo da un terminale normale e scrivi la risposta quando te la chiede.",
            },
            {
                "se": "Hai premuto Ctrl+D (Linux e Mac) o Ctrl+Z (Windows) mentre il programma aspettava.",
                "come": "Rilancia il programma e rispondi con un testo.",
            },
        ],
    },
}
