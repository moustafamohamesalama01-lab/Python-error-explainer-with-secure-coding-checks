# Versione sicura: usa le alternative corrette. Nessuna regola deve scattare.
import ast
import hashlib
import json
import os
import secrets
import sqlite3
import subprocess
import tempfile

import requests
import yaml
from flask import Flask

app = Flask(__name__)

valore = ast.literal_eval("[1, 2]")
dati = json.loads('{"a": 1}')
subprocess.run(["ls"])
segreto_letto = os.environ.get("APP_SEGRETO")
impronta = hashlib.sha256(b"ciao").hexdigest()
config = yaml.safe_load("a: 1")
risposta = requests.get("https://example.com", verify=True)

cur = sqlite3.connect(":memory:").cursor()
cur.execute("SELECT * FROM utenti WHERE nome = ?", ("Ali",))

codice_sicuro = secrets.token_hex(16)
fd, percorso = tempfile.mkstemp()

if __name__ == "__main__":
    app.run(debug=False)
