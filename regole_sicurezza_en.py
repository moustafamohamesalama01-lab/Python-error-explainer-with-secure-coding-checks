# Security rules for learning Python.
# The tool does not run the code: it reads the text and flags insecure practices.
# Purpose: defense and teaching only.

REGOLE = {
    "SEC001": {
        "titolo": "Use of eval() or exec()",
        "gravita": "high",
        "cwe": "CWE-95",
        "cosa": "eval() runs as code any text it receives. If the text comes from a user, that person can make the program do things you did not plan, for example read private files.",
        "sbagliato": "valore = eval(input('Enter a number: '))",
        "giusto": "import ast\ndati = ast.literal_eval('[1, 2, 3]')",
        "opzioni": [
            {
                "se": "The value comes from user input.",
                "come": "Do not use eval(). For a number use int(), for example: number = int(input('Number: ')). If you need a list written as text, use ast.literal_eval().",
            },
            {
                "se": "The value is a fixed value that you wrote in the code.",
                "come": "No special function is needed: write the value directly, for example: my_list = [1, 2, 3]",
            },
            {
                "se": "You need a calculation that changes depending on a formula.",
                "come": "Write a small function that does only that calculation, without running arbitrary text. Example: def add(a, b): return a + b. If the user writes the formula, accept only operations chosen from a fixed list (+, -, *, /).",
            },
        ],
    },
    "SEC002": {
        "titolo": "pickle on untrusted data",
        "gravita": "high",
        "cwe": "CWE-502",
        "cosa": "pickle can run code while it reads a file. If the file comes from an untrusted source, whoever created it can make your computer run commands you did not choose.",
        "sbagliato": "import pickle\ndati = pickle.load(open('dati.pkl', 'rb'))",
        "giusto": "import json\nwith open('dati.json', encoding='utf-8') as f:\n    dati = json.load(f)",
        "opzioni": [
            {
                "se": "The file comes from the internet, from an email or from another user.",
                "come": "Do not open it with pickle. Use json, which reads only simple data and does not run code.",
            },
            {
                "se": "You created the file yourself, on your computer, and nobody else touches it.",
                "come": "pickle is not dangerous in this case, but json is clearer and easier to check. Use json here too.",
            },
            {
                "se": "You need to save complicated Python objects, such as classes.",
                "come": "json cannot save them. It saves only simple data (lists, dictionaries, numbers, texts), and you rebuild the objects in your code.",
            },
        ],
    },
    "SEC003": {
        "titolo": "subprocess with shell=True",
        "gravita": "high",
        "cwe": "CWE-78",
        "cosa": "With shell=True the command is read by the shell, that is the program that understands terminal commands. If part of the command comes from a user, they can add other commands, for example to delete files or read private data.",
        "sbagliato": "import subprocess\nsubprocess.run('ls ' + cartella, shell=True)",
        "giusto": "import subprocess\nsubprocess.run(['ls', '--', cartella])",
        "opzioni": [
            {
                "se": "The command contains a value that comes from the user.",
                "come": "Remove shell=True and pass the command as a list, with one item for each part. Example: subprocess.run(['ls', '--', folder])",
            },
            {
                "se": "The command is fixed, written entirely by you.",
                "come": "Still use the list, as a habit. Example: subprocess.run(['date'])",
            },
            {
                "se": "You need a shell feature, such as pipes between commands or variables.",
                "come": "Do the work in Python instead of using the shell. Example: use os.listdir(folder) to list the files, and a for loop to filter them.",
            },
        ],
    },
    "SEC004": {
        "titolo": "Commands run through the shell (os.system and similar)",
        "gravita": "high",
        "cwe": "CWE-78",
        "cosa": "os.system(), os.popen() and subprocess.getoutput() pass the text to the shell, like shell=True. If the text contains data you do not control, a user can add extra commands and make the computer do actions you did not want.",
        "sbagliato": "import os\nos.system('echo ' + nome)",
        "giusto": "import subprocess\nsubprocess.run(['echo', nome], check=True)",
        "opzioni": [
            {
                "se": "You need to run an external program with parameters.",
                "come": "Use subprocess.run() with a list. Example: subprocess.run(['git', 'status'], check=True)",
            },
            {
                "se": "You only need to read or delete files, not run commands.",
                "come": "Use plain Python, without the shell. Example: os.remove('file.txt') deletes the file file.txt.",
            },
            {
                "se": "You need a command you have never used before.",
                "come": "First read its documentation and check which parts come from outside. Then use subprocess.run() with a list.",
            },
        ],
    },
    "SEC005": {
        "titolo": "Password or key written in the code",
        "gravita": "high",
        "cwe": "CWE-798",
        "cosa": "A password or key written in the code ends up on GitHub or in the hands of whoever receives the file. Anyone who reads the code can use that secret and access your service, for example a database or an online account.",
        "sbagliato": "api_key = 'abc123SEGRETO'",
        "giusto": "import os\napi_key = os.environ['API_KEY']",
        "opzioni": [
            {
                "se": "The secret is needed by the program while it runs on your computer.",
                "come": "Put it in an environment variable and read it with os.environ. The variable is set in the terminal before you start the program. Example: api_key = os.environ['API_KEY']",
            },
            {
                "se": "The secret has already ended up in code uploaded to GitHub.",
                "come": "Change that secret right away, because anyone who saw the code may have copied it. Then remove the value from the code and use an environment variable.",
            },
            {
                "se": "The program handles user passwords.",
                "come": "Never store passwords in plain text, neither in the code nor in a file. Store only a hash, made with a suitable method, as explained in rule SEC006.",
            },
        ],
    },
    "SEC006": {
        "titolo": "Weak hash (MD5 or SHA-1)",
        "gravita": "medium",
        "cwe": "CWE-327",
        "cosa": "MD5 and SHA-1 are old methods: there are ways to create two different texts with the same result, so they are not suitable for checking that a file has not been tampered with. For passwords they are also too fast to try many guesses.",
        "sbagliato": "import hashlib\nimpronta = hashlib.md5(b'ciao').hexdigest()",
        "giusto": "import hashlib\nimpronta = hashlib.sha256(b'ciao').hexdigest()",
        "opzioni": [
            {
                "se": "You only need to check that a file has not changed by accident.",
                "come": "Use hashlib.sha256(). For a large file, read it in pieces rather than all at once, so you do not fill the memory.",
            },
            {
                "se": "You need to store user passwords.",
                "come": "Do not use sha256 alone, because it is too fast for someone trying many passwords. Use hashlib.scrypt() or a library such as bcrypt or argon2, and add a different random value to each password (the salt).",
            },
            {
                "se": "An external system forces you to use MD5 or SHA-1.",
                "come": "Use it only for that case, and write a comment in the code explaining why. From Python 3.9 you can write hashlib.md5(data, usedforsecurity=False): this clearly says it is not used for security. For everything else, use sha256.",
            },
        ],
    },
    "SEC007": {
        "titolo": "yaml.load() without a safe loader",
        "gravita": "high",
        "cwe": "CWE-502",
        "cosa": "yaml.load() with the full loader can create Python objects from the file, and some of these objects can run code. If the file comes from outside, whoever wrote it can make your program do unexpected things.",
        "sbagliato": "import yaml\ndati = yaml.load(testo, Loader=yaml.Loader)",
        "giusto": "import yaml\ndati = yaml.safe_load(testo)",
        "opzioni": [
            {
                "se": "The YAML file comes from outside, from a user or from the internet.",
                "come": "Always use yaml.safe_load(). Example: data = yaml.safe_load(text)",
            },
            {
                "se": "You wrote the file yourself and nobody else touches it.",
                "come": "Still use yaml.safe_load(). It works the same way and avoids problems if the file changes in the future.",
            },
            {
                "se": "You need complex Python objects inside the YAML.",
                "come": "Do not use yaml.load(). Change the data to a simple form (lists, dictionaries, numbers, texts) and check the fields after reading them.",
            },
        ],
    },
    "SEC008": {
        "titolo": "Certificate check disabled",
        "gravita": "high",
        "cwe": "CWE-295",
        "cosa": "With verify=False, requests does not check the site's certificate. Someone on the same network can pretend to be the real site and read or change the data you send, such as passwords or card numbers.",
        "sbagliato": "import requests\nrisposta = requests.get('https://esempio.it', verify=False)",
        "giusto": "import requests\nrisposta = requests.get('https://esempio.it', verify=True)",
        "opzioni": [
            {
                "se": "The site has a valid certificate, but the program gives an error.",
                "come": "Do not disable verification. Check that the address is the right one and that the computer's clock is correct.",
            },
            {
                "se": "The server uses an internal certificate, from a company or a university.",
                "come": "Point to the certificate file of your organization, without disabling verification. Example: requests.get(url, verify='/path/ca.pem')",
            },
            {
                "se": "You are just testing on your computer, with no real data.",
                "come": "Even in a test, do not leave verify=False in the code. Use verify=True and, if needed, a test certificate.",
            },
        ],
    },
    "SEC009": {
        "titolo": "SQL query built with text",
        "gravita": "high",
        "cwe": "CWE-89",
        "cosa": "If you put the user's text inside the query, the user can change the meaning of the query. For example, they can read all the rows of the table instead of just one, or delete them.",
        "sbagliato": "nome = input('Name: ')\ncursore.execute(f\"SELECT * FROM utenti WHERE nome = '{nome}'\")",
        "giusto": "nome = input('Name: ')\ncursore.execute('SELECT * FROM utenti WHERE nome = ?', (nome,))",
        "opzioni": [
            {
                "se": "You use sqlite3.",
                "come": "Write a ? in the query and pass the value separately, in a tuple. Example: cursore.execute('SELECT * FROM utenti WHERE nome = ?', (nome,))",
            },
            {
                "se": "You use another database, such as PostgreSQL or MySQL.",
                "come": "Write a %s in the query and pass the value separately. Example: cursore.execute('SELECT * FROM utenti WHERE nome = %s', (nome,)). Check the documentation of your driver, because the placeholder can change.",
            },
            {
                "se": "The name of a table or a column depends on a choice made by the user.",
                "come": "Placeholders do not work for table or column names. Compare the choice with a fixed list of allowed names, and use only a name that is in that list.",
            },
        ],
    },
    "SEC010": {
        "titolo": "random used for tokens or passwords",
        "gravita": "medium",
        "cwe": "CWE-338",
        "cosa": "random is not designed for security: someone who observes enough generated numbers can predict the next ones. A predictable token or password can therefore be guessed by someone else.",
        "sbagliato": "import random\ntoken = ''.join(random.choice('abc123') for _ in range(16))",
        "giusto": "import secrets\ntoken = secrets.token_hex(16)",
        "opzioni": [
            {
                "se": "The value is needed as an access token or a temporary password.",
                "come": "Use secrets.token_hex(16) or secrets.token_urlsafe(32). Do not use random.",
            },
            {
                "se": "You need to pick a random character from many, to create a password.",
                "come": "Use secrets.choice(). Example: character = secrets.choice('abcdefghijklmnopqrstuvwxyz0123456789')",
            },
            {
                "se": "You need a random number for a game or a simulation, where there is nothing to protect.",
                "come": "random is fine in this case. Example: random.randint(1, 6) for the die in a game.",
            },
        ],
    },
    "SEC011": {
        "titolo": "Flask with debug=True",
        "gravita": "high",
        "cwe": "CWE-489",
        "cosa": "With debug=True Flask shows very detailed errors, with pieces of code and file paths, and the debugger can even run commands. If the site is online, whoever visits it can see a lot of your program and, in worse cases, use it against you.",
        "sbagliato": "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)",
        "giusto": "from flask import Flask\napp = Flask(__name__)\napp.run(debug=False)",
        "opzioni": [
            {
                "se": "You are working on your own computer to learn.",
                "come": "You can use debug=True only locally. Do not start the server on the internet with that setting.",
            },
            {
                "se": "The site is online, for everyone.",
                "come": "Set debug=False. For a public site, use a real server, such as gunicorn, and not app.run().",
            },
            {
                "se": "You want to set the value from outside, depending on the environment.",
                "come": "Read the setting from an environment variable. Example: import os, then app.run(debug=os.environ.get('FLASK_DEBUG') == '1'). In production the variable is not set.",
            },
        ],
    },
    "SEC012": {
        "titolo": "tempfile.mktemp() is not safe",
        "gravita": "medium",
        "cwe": "CWE-377",
        "cosa": "tempfile.mktemp() only creates a file name, but does not create the file. Between the moment you choose the name and the moment you open it, someone else can create a file with that name, and your program writes where it did not mean to.",
        "sbagliato": "import tempfile\nnome = tempfile.mktemp()",
        "giusto": "import tempfile\nwith tempfile.NamedTemporaryFile('w') as f:\n    f.write('dati')",
        "opzioni": [
            {
                "se": "You only need a temporary file to write and read data.",
                "come": "Use tempfile.NamedTemporaryFile(). The file is created right away and deleted at the end of the with block.",
            },
            {
                "se": "You need the file name to pass to another program.",
                "come": "Use tempfile.mkstemp(), which creates the file and gives you its name. Example: fd, name = tempfile.mkstemp(), then close it with os.close(fd) and delete it with os.remove(name) when you are done.",
            },
            {
                "se": "The file goes in a folder where other users also work.",
                "come": "The risk is only with mktemp(). Use tempfile.mkstemp() or NamedTemporaryFile(), which are safe even in a shared folder, or create your own folder with tempfile.mkdtemp() and put the temporary files there.",
            },
        ],
    },
    "SEC013": {
        "titolo": "Reading untrusted XML with a standard parser",
        "gravita": "medium",
        "cwe": "CWE-776",
        "cosa": "A specially built XML file, an \"XML bomb\", can make the program use a lot of memory and freeze. Python's standard parser does not read files from the computer, but other parsers, such as lxml with the wrong settings, can.",
        "sbagliato": "import xml.etree.ElementTree as ET\ndati = '<utente><nome>Anna</nome></utente>'\nradice = ET.fromstring(dati)",
        "giusto": "import defusedxml.ElementTree as ET\ndati = '<utente><nome>Anna</nome></utente>'\nradice = ET.fromstring(dati)",
        "opzioni": [
            {
                "se": "The XML file comes from outside, for example from a user or from the internet.",
                "come": "Use the defusedxml library instead of the standard module: import defusedxml.ElementTree as ET, then ET.fromstring(data). It must be installed with pip.",
            },
            {
                "se": "You use the lxml library.",
                "come": "Disable external entities: parser = etree.XMLParser(resolve_entities=False), then etree.fromstring(data, parser=parser).",
            },
            {
                "se": "You created the file yourself and you trust whoever made it.",
                "come": "You can use the standard module, but never pass it data taken from outside without checking it first.",
            },
        ],
    },
    "SEC014": {
        "titolo": "ECB mode encryption",
        "gravita": "high",
        "cwe": "CWE-327",
        "cosa": "In ECB mode every identical block is encrypted in the same way. Someone who looks at the encrypted data can therefore see the patterns, that is the repeated shapes, of the original message.",
        "sbagliato": "from Crypto.Cipher import AES\nfrom Crypto.Random import get_random_bytes\nchiave = get_random_bytes(16)\ncifratore = AES.new(chiave, AES.MODE_ECB)",
        "giusto": "from cryptography.fernet import Fernet\nchiave = Fernet.generate_key()\ncifratore = Fernet(chiave)\nmessaggio = cifratore.encrypt(b'ciao')",
        "opzioni": [
            {
                "se": "You are writing new code.",
                "come": "Use Fernet from the cryptography library, which already uses secure methods and checks that the data has not been changed: from cryptography.fernet import Fernet, then cipher = Fernet(Fernet.generate_key()).",
            },
            {
                "se": "You need to use AES directly with pycryptodome.",
                "come": "Use GCM mode, which adds a check against changes. Create a new cipher for each message: cipher = AES.new(key, AES.MODE_GCM), then text, tag = cipher.encrypt_and_digest(b'ciao'). Store cipher.nonce and tag together with the text: you need them to decrypt.",
            },
            {
                "se": "You are updating old code that uses ECB.",
                "come": "Do not just change the word ECB: data that is already encrypted cannot be read in the new mode. Ask an expert before changing it.",
            },
        ],
    },
    "SEC015": {
        "titolo": "TLS check disabled in the ssl module",
        "gravita": "high",
        "cwe": "CWE-295",
        "cosa": "Without certificate checking, the program can connect to a fake site without noticing. Someone in the middle of the network can then read or change data, such as passwords and messages.",
        "sbagliato": "import ssl\ncontesto = ssl.create_default_context()\ncontesto.check_hostname = False\ncontesto.verify_mode = ssl.CERT_NONE",
        "giusto": "import ssl\ncontesto = ssl.create_default_context()",
        "opzioni": [
            {
                "se": "You need a normal HTTPS connection.",
                "come": "Use ssl.create_default_context() and do not change the two verification settings. This way the certificate is checked automatically.",
            },
            {
                "se": "You have an internal or test certificate.",
                "come": "Add your trusted certificate without turning off the check: context.load_verify_locations(cafile='internal_certificate.pem').",
            },
            {
                "se": "The program gives certificate errors.",
                "come": "Do not disable the check and do not use ssl._create_unverified_context(). Check the computer's time and the certificate's validity, then ask whoever manages the site.",
            },
        ],
    },
    "SEC016": {
        "titolo": "extractall() on untrusted archives",
        "gravita": "medium",
        "cwe": "CWE-22",
        "cosa": "An archive can contain file names like ../../, which save files outside the chosen folder. This way the program can overwrite important files on the computer.",
        "sbagliato": "import tarfile\nwith tarfile.open('dati.tar.gz') as archivio:\n    archivio.extractall('cartella_sicura')",
        "giusto": "import tarfile\nwith tarfile.open('dati.tar.gz') as archivio:\n    archivio.extractall('cartella_sicura', filter='data')",
        "opzioni": [
            {
                "se": "You use Python 3.12 or later, or a recent patch of versions 3.8-3.11.",
                "come": "Add filter='data' to extractall(), as in the correct example. The filter blocks paths that leave the folder. From Python 3.14, 'data' is already the default behavior, but writing it explicitly keeps the code safe with older versions too.",
            },
            {
                "se": "You use tarfile with an older version of Python.",
                "come": "Check every name before extracting: base = os.path.realpath('safe_folder'), dest = os.path.realpath(os.path.join(base, name)). If os.path.commonpath([base, dest]) is not equal to base, skip that file.",
            },
            {
                "se": "You use zipfile.",
                "come": "zipfile already removes absolute paths and paths with .., but still check how many files there are and how much space they will take before extracting: a small archive can become huge (zip bomb).",
            },
        ],
    },
    "SEC017": {
        "titolo": "except that silently ignores the error",
        "gravita": "low",
        "cwe": "CWE-390",
        "cosa": "If an error is ignored, the program carries on as if nothing happened. Even a security check that fails can pass this way without anyone noticing.",
        "sbagliato": "try:\n    numero = int('42')\nexcept ValueError:\n    pass",
        "giusto": "import logging\ntry:\n    numero = int('42')\nexcept ValueError:\n    logging.exception('Invalid value')\n    raise",
        "opzioni": [
            {
                "se": "The check might fail without you seeing it.",
                "come": "Do not use pass. Log the error with logging, for example logging.exception('Check failed'), so you can find it in the log.",
            },
            {
                "se": "You cannot go on without that data.",
                "come": "Let the program stop: raise the error again with raise, or do not use a try block at all.",
            },
            {
                "se": "You are checking an access permission.",
                "come": "On error, deny access by default: except ValueError: access_allowed = False.",
            },
        ],
    },
    "SEC018": {
        "titolo": "Service open on all network interfaces",
        "gravita": "medium",
        "cwe": "CWE-1327",
        "cosa": "With 0.0.0.0 the service listens on all the network cards of the computer. Anyone on the same network, even in a café or a university, can try to connect.",
        "sbagliato": "import socket\ns = socket.socket()\ns.bind(('0.0.0.0', 5000))\ns.close()",
        "giusto": "import socket\ns = socket.socket()\ns.bind(('127.0.0.1', 5000))\ns.close()",
        "opzioni": [
            {
                "se": "The service is needed only on your computer.",
                "come": "Use 127.0.0.1, for example in Flask: app.run(host='127.0.0.1', port=5000).",
            },
            {
                "se": "It must be reachable by others, for example on a local network.",
                "come": "Open it to everyone (0.0.0.0) only if it is really needed, behind a firewall and with a login. Without a login, anyone can use the service.",
            },
            {
                "se": "You are on a public network, such as the network of a café or a hotel.",
                "come": "Do not use 0.0.0.0. Use 127.0.0.1 and check that the computer's firewall is on.",
            },
        ],
    },
    "SEC019": {
        "titolo": "DEBUG = True in the settings",
        "gravita": "medium",
        "cwe": "CWE-489",
        "cosa": "With DEBUG on, error pages show internal details, such as file paths and variables. An attacker can use this information to work out how to get into the site.",
        "sbagliato": "# settings.py\nDEBUG = True",
        "giusto": "import os\nDEBUG = os.environ.get('DJANGO_DEBUG', 'False') == 'True'",
        "opzioni": [
            {
                "se": "You are developing on your own computer.",
                "come": "Read DEBUG from an environment variable, with False as the default value: DEBUG = os.environ.get('DJANGO_DEBUG', 'False') == 'True'.",
            },
            {
                "se": "The site is online, that is, in production.",
                "come": "Set DEBUG = False and check that ALLOWED_HOSTS contains only the names of your site, for example ALLOWED_HOSTS = ['mysite.com'].",
            },
            {
                "se": "You have already uploaded the file with DEBUG = True to GitHub.",
                "come": "Remove the fixed value from the file and make a new commit, that is a save with a note. The old file stays in the history: also change the secret keys, if there are any.",
            },
        ],
    },
}
