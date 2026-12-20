# Regole di sicurezza per imparare Python.
# Lo strumento non esegue il codice: legge il testo e segnala le pratiche insicure.
# Scopo: solo difesa e insegnamento.

REGOLE = {
    "SEC001": {
        "titolo": "Uso di eval() o exec()",
        "gravita": "alta",
        "cwe": "CWE-95",
        "cosa": "eval() esegue come codice qualsiasi testo riceva. Se il testo viene da un utente, quella persona può far fare al programma cose che tu non hai previsto, ad esempio leggere file privati.",
        "sbagliato": "valore = eval(input('Inserisci un numero: '))",
        "giusto": "import ast\ndati = ast.literal_eval('[1, 2, 3]')",
        "opzioni": [
            {
                "se": "Il valore viene da un input dell'utente.",
                "come": "Non usare eval(). Per un numero usa int(), ad esempio: numero = int(input('Numero: ')). Se serve una lista scritta come testo, usa ast.literal_eval().",
            },
            {
                "se": "Il valore è un dato fisso scritto da te nel codice.",
                "come": "Non serve nessuna funzione speciale: scrivi direttamente il valore, ad esempio: lista = [1, 2, 3]",
            },
            {
                "se": "Devi fare un calcolo che cambia a seconda di una formula.",
                "come": "Scrivi una piccola funzione che fa solo quel calcolo, senza eseguire testo arbitrario. Esempio: def somma(a, b): return a + b. Se è l'utente a scrivere la formula, accetta solo operazioni scelte da una lista fissa (+, -, *, /).",
            },
        ],
    },
    "SEC002": {
        "titolo": "pickle su dati non fidati",
        "gravita": "alta",
        "cwe": "CWE-502",
        "cosa": "pickle può eseguire codice mentre legge un file. Se il file arriva da una fonte non fidata, chi lo ha creato può far eseguire al tuo computer comandi che tu non hai scelto.",
        "sbagliato": "import pickle\ndati = pickle.load(open('dati.pkl', 'rb'))",
        "giusto": "import json\nwith open('dati.json', encoding='utf-8') as f:\n    dati = json.load(f)",
        "opzioni": [
            {
                "se": "Il file arriva da internet, da una email o da un altro utente.",
                "come": "Non aprirlo con pickle. Usa json, che legge solo dati semplici e non esegue codice.",
            },
            {
                "se": "Il file lo hai creato tu, sul tuo computer, e nessun altro lo tocca.",
                "come": "pickle in questo caso non è pericoloso, ma json è più chiaro e più facile da controllare. Usa json anche qui.",
            },
            {
                "se": "Devi salvare oggetti Python complicati, come classi.",
                "come": "json non li salva. Salva solo dati semplici (liste, dizionari, numeri, testi) e ricostruisci gli oggetti nel tuo codice.",
            },
        ],
    },
    "SEC003": {
        "titolo": "subprocess con shell=True",
        "gravita": "alta",
        "cwe": "CWE-78",
        "cosa": "Con shell=True il comando viene letto dalla shell, cioè il programma che capisce i comandi del terminale. Se una parte del comando viene da un utente, lui può aggiungere altri comandi, per esempio per cancellare file o leggere dati privati.",
        "sbagliato": "import subprocess\nsubprocess.run('ls ' + cartella, shell=True)",
        "giusto": "import subprocess\nsubprocess.run(['ls', '--', cartella])",
        "opzioni": [
            {
                "se": "Il comando contiene un valore che arriva dall'utente.",
                "come": "Togli shell=True e passa il comando come lista, con una voce per ogni parte. Esempio: subprocess.run(['ls', '--', cartella])",
            },
            {
                "se": "Il comando è fisso, scritto tutto da te.",
                "come": "Anche in questo caso usa la lista, per abitudine. Esempio: subprocess.run(['date'])",
            },
            {
                "se": "Ti serve una funzione della shell, come i tubi tra comandi o le variabili.",
                "come": "Fai il lavoro in Python invece di usare la shell. Esempio: usa os.listdir(cartella) per elencare i file e un for per filtrarli.",
            },
        ],
    },
    "SEC004": {
        "titolo": "Comandi lanciati tramite la shell (os.system e simili)",
        "gravita": "alta",
        "cwe": "CWE-78",
        "cosa": "os.system(), os.popen() e subprocess.getoutput() passano il testo alla shell, come shell=True. Se il testo contiene dati che non controlli, un utente può inserire comandi extra e far fare al computer azioni che non volevi.",
        "sbagliato": "import os\nos.system('echo ' + nome)",
        "giusto": "import subprocess\nsubprocess.run(['echo', nome], check=True)",
        "opzioni": [
            {
                "se": "Devi lanciare un programma esterno con dei parametri.",
                "come": "Usa subprocess.run() con una lista. Esempio: subprocess.run(['git', 'status'], check=True)",
            },
            {
                "se": "Devi solo leggere o cancellare file, non lanciare comandi.",
                "come": "Usa direttamente Python, senza la shell. Esempio: os.remove('file.txt') cancella il file file.txt.",
            },
            {
                "se": "Ti serve un comando che non hai mai usato prima.",
                "come": "Prima leggi la sua documentazione e controlla quali parti arrivano da fuori. Poi usa subprocess.run() con la lista.",
            },
        ],
    },
    "SEC005": {
        "titolo": "Password o chiave scritta nel codice",
        "gravita": "alta",
        "cwe": "CWE-798",
        "cosa": "Una password o una chiave scritta nel codice finisce su GitHub o in mano a chi riceve il file. Chiunque legga il codice può usare quel segreto e accedere al tuo servizio, per esempio a un database o a un conto online.",
        "sbagliato": "api_key = 'abc123SEGRETO'",
        "giusto": "import os\napi_key = os.environ['API_KEY']",
        "opzioni": [
            {
                "se": "Il segreto serve al programma mentre gira sul tuo computer.",
                "come": "Mettilo in una variabile d'ambiente e leggilo con os.environ. La variabile si imposta nel terminale prima di avviare il programma. Esempio: api_key = os.environ['API_KEY']",
            },
            {
                "se": "Il segreto è già finito nel codice caricato su GitHub.",
                "come": "Cambia subito quel segreto, perché chi ha visto il codice può averlo copiato. Poi togli il valore dal codice e usa una variabile d'ambiente.",
            },
            {
                "se": "Il programma gestisce password di utenti.",
                "come": "Non salvare mai le password in chiaro, né nel codice né in un file. Salva solo un hash con un metodo adatto, come spiegato nella regola SEC006.",
            },
        ],
    },
    "SEC006": {
        "titolo": "Hash debole (MD5 o SHA-1)",
        "gravita": "media",
        "cwe": "CWE-327",
        "cosa": "MD5 e SHA-1 sono metodi vecchi: esistono modi per creare due testi diversi con lo stesso risultato, quindi non sono adatti a controllare che un file non sia stato manomesso. Per le password sono inoltre troppo veloci da provare.",
        "sbagliato": "import hashlib\nimpronta = hashlib.md5(b'ciao').hexdigest()",
        "giusto": "import hashlib\nimpronta = hashlib.sha256(b'ciao').hexdigest()",
        "opzioni": [
            {
                "se": "Devi solo controllare che un file non sia cambiato per errore.",
                "come": "Usa hashlib.sha256(). Per un file grande leggilo a pezzi, non tutto insieme, per non riempire la memoria.",
            },
            {
                "se": "Devi salvare le password degli utenti.",
                "come": "Non usare sha256 da solo, perché è troppo veloce per chi prova tante password. Usa hashlib.scrypt() oppure una libreria come bcrypt o argon2, e aggiungi a ogni password un valore casuale diverso (il sale).",
            },
            {
                "se": "Un sistema esterno ti obbliga a usare MD5 o SHA-1.",
                "come": "Usalo solo per quel caso, e scrivi nel codice un commento che spiega perché. Da Python 3.9 puoi scrivere hashlib.md5(dati, usedforsecurity=False): così dici chiaramente che non serve per la sicurezza. Per tutto il resto usa sha256.",
            },
        ],
    },
    "SEC007": {
        "titolo": "yaml.load() senza loader sicuro",
        "gravita": "alta",
        "cwe": "CWE-502",
        "cosa": "yaml.load() con il loader completo può creare oggetti Python a partire dal file, e alcuni di questi oggetti possono eseguire codice. Se il file arriva da fuori, chi lo ha scritto può far fare al tuo programma cose non previste.",
        "sbagliato": "import yaml\ndati = yaml.load(testo, Loader=yaml.Loader)",
        "giusto": "import yaml\ndati = yaml.safe_load(testo)",
        "opzioni": [
            {
                "se": "Il file YAML arriva da fuori, da un utente o da internet.",
                "come": "Usa sempre yaml.safe_load(). Esempio: dati = yaml.safe_load(testo)",
            },
            {
                "se": "Il file lo hai scritto tu e nessun altro lo tocca.",
                "come": "Usa comunque yaml.safe_load(). Funziona allo stesso modo e ti evita problemi se il file cambia in futuro.",
            },
            {
                "se": "Ti servono oggetti Python complessi dentro lo YAML.",
                "come": "Non usare yaml.load(). Cambia i dati in forma semplice (liste, dizionari, numeri, testi) e controlla i campi dopo la lettura.",
            },
        ],
    },
    "SEC008": {
        "titolo": "Controllo del certificato disattivato",
        "gravita": "alta",
        "cwe": "CWE-295",
        "cosa": "Con verify=False requests non controlla il certificato del sito. Un malintenzionato sulla stessa rete può fingersi il sito vero e leggere o cambiare i dati che invii, come password o numeri di carta.",
        "sbagliato": "import requests\nrisposta = requests.get('https://esempio.it', verify=False)",
        "giusto": "import requests\nrisposta = requests.get('https://esempio.it', verify=True)",
        "opzioni": [
            {
                "se": "Il sito ha un certificato valido, ma il programma dà errore.",
                "come": "Non disattivare la verifica. Controlla che l'indirizzo sia quello giusto e che l'orologio del computer sia corretto.",
            },
            {
                "se": "Il server usa un certificato interno, di un'azienda o di un'università.",
                "come": "Indica il file del certificato della tua organizzazione, senza disattivare la verifica. Esempio: requests.get(url, verify='/percorso/ca.pem')",
            },
            {
                "se": "Stai solo facendo una prova sul tuo computer, senza dati veri.",
                "come": "Anche in prova non lasciare verify=False nel codice. Usa verify=True e, se serve, un certificato di prova.",
            },
        ],
    },
    "SEC009": {
        "titolo": "Query SQL costruita con il testo",
        "gravita": "alta",
        "cwe": "CWE-89",
        "cosa": "Se unisci il testo dell'utente dentro la query, l'utente può cambiare il senso della query. Per esempio può leggere tutte le righe della tabella invece di una sola, oppure cancellarle.",
        "sbagliato": "nome = input('Nome: ')\ncursore.execute(f\"SELECT * FROM utenti WHERE nome = '{nome}'\")",
        "giusto": "nome = input('Nome: ')\ncursore.execute('SELECT * FROM utenti WHERE nome = ?', (nome,))",
        "opzioni": [
            {
                "se": "Usi sqlite3.",
                "come": "Scrivi un ? nella query e passa il valore a parte, in una tupla. Esempio: cursore.execute('SELECT * FROM utenti WHERE nome = ?', (nome,))",
            },
            {
                "se": "Usi un altro database, come PostgreSQL o MySQL.",
                "come": "Scrivi un %s nella query e passa il valore a parte. Esempio: cursore.execute('SELECT * FROM utenti WHERE nome = %s', (nome,)). Controlla la documentazione del tuo driver, perché il segnaposto può cambiare.",
            },
            {
                "se": "Il nome di una tabella o di una colonna dipende da una scelta dell'utente.",
                "come": "I segnaposto non funzionano per i nomi delle tabelle. Confronta la scelta con una lista fissa di nomi ammessi, e usa solo un nome presente in quella lista.",
            },
        ],
    },
    "SEC010": {
        "titolo": "random usato per token o password",
        "gravita": "media",
        "cwe": "CWE-338",
        "cosa": "random non è pensato per la sicurezza: chi osserva abbastanza numeri generati può prevedere quelli successivi. Un token o una password prevedibile può quindi essere indovinato da qualcun altro.",
        "sbagliato": "import random\ntoken = ''.join(random.choice('abc123') for _ in range(16))",
        "giusto": "import secrets\ntoken = secrets.token_hex(16)",
        "opzioni": [
            {
                "se": "Il valore serve come token di accesso o password temporanea.",
                "come": "Usa secrets.token_hex(16) oppure secrets.token_urlsafe(32). Non usare random.",
            },
            {
                "se": "Devi scegliere un carattere a caso tra molti, per creare una password.",
                "come": "Usa secrets.choice(). Esempio: carattere = secrets.choice('abcdefghijklmnopqrstuvwxyz0123456789')",
            },
            {
                "se": "Ti serve un numero a caso per un gioco o una simulazione, dove non c'è nulla da proteggere.",
                "come": "random va bene in questo caso. Esempio: random.randint(1, 6) per un dado di un gioco.",
            },
        ],
    },
    "SEC011": {
        "titolo": "Flask con debug=True",
        "gravita": "alta",
        "cwe": "CWE-489",
        "cosa": "Con debug=True Flask mostra errori molto dettagliati, con pezzi di codice e percorsi dei file, e il debugger può anche eseguire comandi. Se il sito è online, chi lo visita può vedere molto del tuo programma e, in casi peggiori, usarlo contro di te.",
        "sbagliato": "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)",
        "giusto": "from flask import Flask\napp = Flask(__name__)\napp.run(debug=False)",
        "opzioni": [
            {
                "se": "Stai lavorando sul tuo computer per imparare.",
                "come": "Puoi usare debug=True solo in locale. Non far partire il server su internet con quella impostazione.",
            },
            {
                "se": "Il sito è online, per tutti.",
                "come": "Metti debug=False. Per il sito pubblico usa un server vero, come gunicorn, e non app.run().",
            },
            {
                "se": "Vuoi decidere il valore dall'esterno, a seconda dell'ambiente.",
                "come": "Leggi l'impostazione da una variabile d'ambiente. Esempio: import os, poi app.run(debug=os.environ.get('FLASK_DEBUG') == '1'). In produzione la variabile non viene impostata.",
            },
        ],
    },
    "SEC012": {
        "titolo": "tempfile.mktemp() non sicuro",
        "gravita": "media",
        "cwe": "CWE-377",
        "cosa": "tempfile.mktemp() crea solo un nome di file, ma non crea il file. Tra il momento in cui scegli il nome e quello in cui lo apri, qualcun altro può creare un file con quel nome, e il tuo programma scrive dove non voleva.",
        "sbagliato": "import tempfile\nnome = tempfile.mktemp()",
        "giusto": "import tempfile\nwith tempfile.NamedTemporaryFile('w') as f:\n    f.write('dati')",
        "opzioni": [
            {
                "se": "Ti serve solo un file temporaneo per scrivere e leggere dati.",
                "come": "Usa tempfile.NamedTemporaryFile(). Il file viene creato subito e cancellato alla fine del blocco with.",
            },
            {
                "se": "Ti serve il nome del file per passarlo a un altro programma.",
                "come": "Usa tempfile.mkstemp(), che crea il file e ti dà il nome. Esempio: fd, nome = tempfile.mkstemp(), poi chiudi con os.close(fd) e cancella il file con os.remove(nome) quando hai finito.",
            },
            {
                "se": "Il file va in una cartella dove lavorano anche altri utenti.",
                "come": "Il rischio è solo con mktemp(). Usa tempfile.mkstemp() o NamedTemporaryFile(), che sono sicuri anche nella cartella comune, oppure crea una cartella tua con tempfile.mkdtemp() e metti lì i file temporanei.",
            },
        ],
    },
    "SEC013": {
        "titolo": "Lettura di XML non fidato con parser standard",
        "gravita": "media",
        "cwe": "CWE-776",
        "cosa": "Un file XML costruito ad arte, una \"bomba XML\", può far consumare molta memoria al programma e bloccarlo. Il parser standard di Python non legge file del computer, ma altri parser, come lxml con le impostazioni sbagliate, possono farlo.",
        "sbagliato": "import xml.etree.ElementTree as ET\ndati = '<utente><nome>Anna</nome></utente>'\nradice = ET.fromstring(dati)",
        "giusto": "import defusedxml.ElementTree as ET\ndati = '<utente><nome>Anna</nome></utente>'\nradice = ET.fromstring(dati)",
        "opzioni": [
            {
                "se": "Il file XML arriva da fuori, per esempio da un utente o da internet.",
                "come": "Usa la libreria defusedxml al posto del modulo standard: import defusedxml.ElementTree as ET, poi ET.fromstring(dati). Va installata con pip.",
            },
            {
                "se": "Usi la libreria lxml.",
                "come": "Disattiva le entità esterne: parser = etree.XMLParser(resolve_entities=False), poi etree.fromstring(dati, parser=parser).",
            },
            {
                "se": "Il file l'hai creato tu e ti fidi di chi lo ha fatto.",
                "come": "Puoi usare il modulo standard, ma non passargli mai dati presi da fuori senza prima controllarli.",
            },
        ],
    },
    "SEC014": {
        "titolo": "Cifratura in modalità ECB",
        "gravita": "alta",
        "cwe": "CWE-327",
        "cosa": "In modalità ECB ogni blocco uguale viene cifrato nello stesso modo. Chi guarda i dati cifrati può quindi vedere gli schemi, cioè i motivi che si ripetono, del messaggio originale.",
        "sbagliato": "from Crypto.Cipher import AES\nfrom Crypto.Random import get_random_bytes\nchiave = get_random_bytes(16)\ncifratore = AES.new(chiave, AES.MODE_ECB)",
        "giusto": "from cryptography.fernet import Fernet\nchiave = Fernet.generate_key()\ncifratore = Fernet(chiave)\nmessaggio = cifratore.encrypt(b'ciao')",
        "opzioni": [
            {
                "se": "Scrivi codice nuovo.",
                "come": "Usa Fernet della libreria cryptography, che usa già metodi sicuri e controlla che i dati non siano stati cambiati: from cryptography.fernet import Fernet, poi cifratore = Fernet(Fernet.generate_key()).",
            },
            {
                "se": "Devi usare AES direttamente con pycryptodome.",
                "come": "Usa la modalità GCM, che aggiunge un controllo contro le modifiche. Crea un cifratore nuovo per ogni messaggio: cifratore = AES.new(chiave, AES.MODE_GCM), poi testo, tag = cifratore.encrypt_and_digest(b'ciao'). Salva insieme al testo anche cifratore.nonce e tag: servono per decifrare.",
            },
            {
                "se": "Stai aggiornando codice vecchio che usa ECB.",
                "come": "Non cambiare solo la parola ECB: i dati già cifrati non si leggono più nel nuovo modo. Chiedi a un esperto prima di cambiare.",
            },
        ],
    },
    "SEC015": {
        "titolo": "Controllo TLS disattivato nel modulo ssl",
        "gravita": "alta",
        "cwe": "CWE-295",
        "cosa": "Senza controllo del certificato, il programma può collegarsi a un sito falso senza accorgersene. Chi si trova in mezzo alla rete può così leggere o cambiare i dati, come password e messaggi.",
        "sbagliato": "import ssl\ncontesto = ssl.create_default_context()\ncontesto.check_hostname = False\ncontesto.verify_mode = ssl.CERT_NONE",
        "giusto": "import ssl\ncontesto = ssl.create_default_context()",
        "opzioni": [
            {
                "se": "Ti serve una connessione HTTPS normale.",
                "come": "Usa ssl.create_default_context() e non cambiare le due impostazioni di controllo. Così il certificato viene verificato da solo.",
            },
            {
                "se": "Hai un certificato interno o di prova.",
                "come": "Aggiungi il tuo certificato di fiducia, senza spegnere il controllo: contesto.load_verify_locations(cafile='certificato_interno.pem').",
            },
            {
                "se": "Il programma dà errori di certificato.",
                "come": "Non disattivare il controllo e non usare ssl._create_unverified_context(). Controlla l'ora del computer e la validità del certificato, poi chiedi a chi gestisce il sito.",
            },
        ],
    },
    "SEC016": {
        "titolo": "extractall() su archivi non fidati",
        "gravita": "media",
        "cwe": "CWE-22",
        "cosa": "Un archivio può contenere nomi di file come ../../, che salvano file fuori dalla cartella scelta. Così il programma può sovrascrivere file importanti del computer.",
        "sbagliato": "import tarfile\nwith tarfile.open('dati.tar.gz') as archivio:\n    archivio.extractall('cartella_sicura')",
        "giusto": "import tarfile\nwith tarfile.open('dati.tar.gz') as archivio:\n    archivio.extractall('cartella_sicura', filter='data')",
        "opzioni": [
            {
                "se": "Usi Python 3.12 o più recente, oppure una patch recente delle versioni 3.8-3.11.",
                "come": "Aggiungi filter='data' a extractall(), come nell'esempio giusto. Il filtro blocca i percorsi che escono dalla cartella. Da Python 3.14 'data' è già il comportamento predefinito, ma scriverlo esplicitamente rende il codice sicuro anche con versioni più vecchie.",
            },
            {
                "se": "Usi tarfile con una versione di Python più vecchia.",
                "come": "Controlla ogni nome prima di estrarre: base = os.path.realpath('cartella_sicura'), dest = os.path.realpath(os.path.join(base, nome)). Se os.path.commonpath([base, dest]) non è uguale a base, salta quel file.",
            },
            {
                "se": "Usi zipfile.",
                "come": "zipfile toglie già i percorsi assoluti e quelli con .., ma controlla comunque quanti file ci sono e quanto spazio occuperanno prima di estrarre: un archivio piccolo può diventare enorme (bomba zip).",
            },
        ],
    },
    "SEC017": {
        "titolo": "except che ignora l'errore in silenzio",
        "gravita": "bassa",
        "cwe": "CWE-390",
        "cosa": "Se un errore viene ignorato, il programma va avanti come se niente fosse. Anche un controllo di sicurezza che fallisce può così passare senza che nessuno se ne accorga.",
        "sbagliato": "try:\n    numero = int('42')\nexcept ValueError:\n    pass",
        "giusto": "import logging\ntry:\n    numero = int('42')\nexcept ValueError:\n    logging.exception('Valore non valido')\n    raise",
        "opzioni": [
            {
                "se": "Il controllo potrebbe fallire senza che tu lo veda.",
                "come": "Non usare pass. Registra l'errore con logging, per esempio logging.exception('Controllo fallito'), così lo trovi nel registro.",
            },
            {
                "se": "Non puoi andare avanti senza quel dato.",
                "come": "Lascia che il programma si fermi: rilancia l'errore con raise, oppure non mettere il try.",
            },
            {
                "se": "Stai controllando un permesso di accesso.",
                "come": "In caso di errore, nega l'accesso di default: except ValueError: accesso_consentito = False.",
            },
        ],
    },
    "SEC018": {
        "titolo": "Servizio aperto a tutte le interfacce di rete",
        "gravita": "media",
        "cwe": "CWE-1327",
        "cosa": "Con 0.0.0.0 il servizio ascolta su tutte le schede di rete del computer. Chiunque sia sulla stessa rete, anche in un bar o in un'università, può provare a collegarsi.",
        "sbagliato": "import socket\ns = socket.socket()\ns.bind(('0.0.0.0', 5000))\ns.close()",
        "giusto": "import socket\ns = socket.socket()\ns.bind(('127.0.0.1', 5000))\ns.close()",
        "opzioni": [
            {
                "se": "Il servizio serve solo sul tuo computer.",
                "come": "Usa 127.0.0.1, per esempio in Flask: app.run(host='127.0.0.1', port=5000).",
            },
            {
                "se": "Deve essere raggiungibile da altri, per esempio in rete locale.",
                "come": "Apri a tutti (0.0.0.0) solo se serve davvero, dietro un firewall e con un login. Senza login chiunque può usare il servizio.",
            },
            {
                "se": "Sei su una rete pubblica, come quella di un bar o di un hotel.",
                "come": "Non usare 0.0.0.0. Usa 127.0.0.1 e controlla che il firewall del computer sia attivo.",
            },
        ],
    },
    "SEC019": {
        "titolo": "DEBUG = True nelle impostazioni",
        "gravita": "media",
        "cwe": "CWE-489",
        "cosa": "Con DEBUG acceso, le pagine di errore mostrano dettagli interni, come percorsi di file e variabili. Chi attacca può usare queste informazioni per capire come entrare nel sito.",
        "sbagliato": "# settings.py\nDEBUG = True",
        "giusto": "import os\nDEBUG = os.environ.get('DJANGO_DEBUG', 'False') == 'True'",
        "opzioni": [
            {
                "se": "Stai sviluppando sul tuo computer.",
                "come": "Leggi DEBUG da una variabile d'ambiente, con False come valore di default: DEBUG = os.environ.get('DJANGO_DEBUG', 'False') == 'True'.",
            },
            {
                "se": "Il sito è online, cioè in produzione.",
                "come": "Imposta DEBUG = False e controlla che ALLOWED_HOSTS contenga solo i nomi del tuo sito, per esempio ALLOWED_HOSTS = ['miosito.it'].",
            },
            {
                "se": "Hai già caricato il file con DEBUG = True su GitHub.",
                "come": "Togli il valore fisso dal file e fai un nuovo commit, cioè un salvataggio con una nota. Il vecchio file resta nella cronologia: cambia anche le chiavi segrete, se ce ne sono.",
            },
        ],
    },
}
