# spiega-errore

Uno strumento per chi impara Python, con un'attenzione particolare alla sicurezza.

Non corregge il codice di nascosto. Ti spiega il problema e ti fa scegliere il tuo caso
("se intendevi questo... se intendevi quest'altro..."), così impari davvero.

Ha tre parti:

1. Spiega gli errori di Python (quando il programma si ferma).
2. Controlla la sicurezza del codice, senza eseguirlo (19 regole).
3. Ti fa esercitare: prima provi tu a capire, poi leggi la spiegazione. C'è anche un quiz,
   e un riepilogo di cosa ti conviene ripassare.

Serve solo Python 3.9 o più recente. Non ha bisogno di installare niente.

Su Windows, se `python` non funziona, prova `py` al suo posto:

    py spiega_errore.py nome_file.py

Su Mac e Linux di solito si scrive `python3`.

## Uso

Spiegare un errore (esegue il file):

    python spiega_errore.py nome_file.py

Per aprire il terminale nella cartella giusta: in Visual Studio Code scegli
Terminale > Nuovo terminale. Altrimenti scrivi `cd` e il percorso della cartella
spiega-errore, prima dei comandi qui sotto.

Controllare la sicurezza (NON esegue il file, lo legge soltanto):

    python spiega_errore.py --sicurezza nome_file.py

Vedere l'elenco delle regole, o leggerne una:

    python spiega_errore.py --regole
    python spiega_errore.py --spiega SEC009

Esercitarti:

    python spiega_errore.py --impara nome_file.py
    python spiega_errore.py --quiz
    python spiega_errore.py --progressi
    python spiega_errore.py --trova-bug

Con `--trova-bug` scegli tu i voti per mettere alla prova il calcolo della media.
Scrivili separati da spazi, per esempio `6 8`. Puoi usare anche `7,5` o `7.5`.
Confronta il risultato del programma con la media giusta. Se coincidono, prova
con altri voti. Per uscire premi Invio su una riga vuota.

Con `--impara` il programma gira come al solito, ma quando c'è un errore ti fa prima
fermare e pensare a cosa vuol dire, e solo dopo mostra la spiegazione. Alla fine sei tu a dire
se avevi capito giusto (non lo controlla il programma). Con `--quiz` ti propone sei domande:
"che errore dà questo codice?" e "quale di questi due codici è insicuro?". Le risposte
giuste e sbagliate sono salvate in un piccolo file sul tuo computer (`.spiega_errore_progressi.json`
nella tua cartella personale, non viene mandato da nessuna parte). Con `--progressi` vedi
cosa ti conviene ripassare. Provare a ricordare e a indovinare prima di leggere la risposta
è uno dei modi di studiare che funzionano meglio, e questo strumento lo mette in pratica.

Esempio di controllo di sicurezza:

    Riga 8: Query SQL costruita con il testo [SEC009, CWE-89, gravità alta]
      Codice: cur.execute(f"SELECT * FROM utenti WHERE nome = '{nome}'")
      Perché è pericoloso: Se unisci il testo dell'utente dentro la query...
      Se intendevi:
        1) Usi sqlite3.
        2) Usi un altro database, come PostgreSQL o MySQL.
        3) Il nome di una tabella o di una colonna dipende da una scelta dell'utente.
      Quale è il tuo caso? Numero: 1
      Come si risolve: Scrivi un ? nella query e passa il valore a parte...

Il codice di uscita è 0 se non trova problemi, 2 se ne trova (utile in uno script).

## Le 19 regole di sicurezza

| Codice | Problema | CWE |
|--------|----------|-----|
| SEC001 | eval() o exec() | CWE-95 |
| SEC002 | pickle su dati non fidati | CWE-502 |
| SEC003 | subprocess con shell=True | CWE-78 |
| SEC004 | Comandi lanciati tramite la shell (os.system, os.popen...) | CWE-78 |
| SEC005 | Password o chiave scritta nel codice | CWE-798 |
| SEC006 | Hash debole (MD5, SHA-1) | CWE-327 |
| SEC007 | yaml.load() senza loader sicuro | CWE-502 |
| SEC008 | Controllo del certificato disattivato (verify=False) | CWE-295 |
| SEC009 | Query SQL costruita con il testo | CWE-89 |
| SEC010 | random usato per token o password | CWE-338 |
| SEC011 | Flask con debug=True | CWE-489 |
| SEC012 | tempfile.mktemp() | CWE-377 |
| SEC013 | XML non fidato con il parser standard | CWE-776 |
| SEC014 | Cifratura in modalità ECB | CWE-327 |
| SEC015 | Controllo TLS disattivato nel modulo ssl | CWE-295 |
| SEC016 | extractall() su archivi non fidati | CWE-22 |
| SEC017 | except che ignora l'errore in silenzio | CWE-390 |
| SEC018 | Servizio aperto a tutte le interfacce (0.0.0.0) | CWE-1327 |
| SEC019 | DEBUG = True nelle impostazioni | CWE-489 |

Ogni regola ha: perché è pericolosa, un esempio sbagliato, un esempio giusto,
e le opzioni "se intendevi questo".

Il programma capisce gli import: `from subprocess import run` o
`import xml.etree.ElementTree as ET` vengono riconosciuti.

La cartella `esempi/` contiene un file di prova per ogni regola (non vanno eseguiti,
servono per i test) e un file `esempio_sicuro.py` che non deve far scattare nulla.

## Errori di Python che spiega

NameError, SyntaxError, IndentationError, TypeError, IndexError, ValueError,
KeyError, AttributeError, ModuleNotFoundError, ImportError, FileNotFoundError, ZeroDivisionError,
UnboundLocalError, EOFError.

## Limiti (onestà)

- Cerca solo schemi noti nel codice. Se non trova niente, non vuol dire che il codice sia sicuro.
- Può dare falsi allarmi: non sa da dove arrivano i dati. Per esempio una query SQL fatta con
  un f-string è sempre segnalata, anche se il valore è sicuro. Le opzioni spiegano questi casi.
- Può non vedere un problema se il codice è scritto in modo insolito.
  Per esempio non riconosce ancora pd.read_pickle(), shelve, asyncio.create_subprocess_shell(),
  le password corte come "1234" e le query SQL passate a pandas o a text(). Sono limiti noti.
- Quando esegue un file, i messaggi di errore compaiono dopo il resto dell'output del programma.
- Non sa quale delle opzioni è il tuo caso: te lo chiede. Anche in `--impara` il programma non
  valuta la tua idea: ti chiede se avevi capito.
- Il riconoscimento delle password nel codice cerca nomi come password, token, secret e
  valori lunghi almeno 6 caratteri: una password cortissima come "1234" non viene segnalata.
- Non sostituisce strumenti professionali come Bandit o Semgrep. Lo scopo qui è didattico:
  spiegare, con parole semplici e con scelte, perché una cosa è pericolosa.

## Test

    python -m unittest

I test controllano anche che ogni regola abbia il suo file di prova, e che il codice sicuro
non faccia scattare nessun allarme.

## Contribuire

Vedi CONTRIBUTING.md: spiega come aggiungere una regola, passo per passo.
Idee e falsi allarmi si segnalano con le issue.

## Idee per il futuro

- Estensione per Visual Studio Code, con le spiegazioni mentre scrivi.
- Più regole di sicurezza (password, file, web).
- Correggere il codice automaticamente, solo se lo scegli tu.
- Dopo la tua scelta, mostrare la tua riga già riscritta nel modo sicuro (senza cambiare il file), e fare più domande per capire cosa volevi fare.
- Regole anche in inglese.

## Licenza

MIT. Vedi il file LICENSE.

## New features

- `python spiega_errore.py --limiti file.py`: runs the file with time (60 s), memory (256 MB) and process limits, and hides environment variables that look like secrets. **This is not a sandbox**: the program can still use your files and the network.
- `python spiega_errore.py --en ...`: English output (put `--en` first), or set `SPIEGA_ERRORE_LANG=en`.
- `python gui.py [file.py]`: editor with security check and error explanations (Italian).
- `--quiz` asks more often about the topics you got wrong.
- `python tutor.py`: data path, guided fix and 48-hour retest. See [docs/TUTOR.md](docs/TUTOR.md).
- VS Code extension (experimental): see [vscode/README.md](vscode/README.md).

- `python spiega_errore.py --lab media`: un programma senza errori di Python che sbaglia la media; scegli la correzione.
- `python spiega_errore.py --intento`: con un 7 volevi 8 oppure "71"?
