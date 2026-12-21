"""Stampa i problemi di sicurezza in JSON, per gli editor. Non esegue il file."""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sicurezza
from lingua import regole


def diagnostica(nome_file):
    return [
        {
            "line": p["riga"],
            "rule": p["codice"],
            "message": f"{regole()[p['codice']]['titolo']} "
                       f"({regole()[p['codice']]['cwe']}). "
                       f"{regole()[p['codice']]['cosa']}",
        }
        for p in sicurezza.analizza_file(nome_file)
    ]


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Uso: python diagnostica.py nome_file.py")
    try:
        risultato = diagnostica(sys.argv[1])
    except (OSError, SyntaxError, ValueError, LookupError, RecursionError, MemoryError):
        sys.exit(1)
    print(json.dumps(risultato))
