# Esempio insicuro: extractall senza l'argomento filter
# (rischio di path traversal da un archivio non fidato)
import tarfile

with tarfile.open("archivio.tar") as archivio:
    archivio.extractall("cartella")
