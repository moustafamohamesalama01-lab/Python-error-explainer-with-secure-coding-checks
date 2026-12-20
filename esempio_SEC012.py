# Insicuro: tempfile.mktemp crea un nome senza aprire il file, rischio di race condition.
# Il percorso e' finto e innocuo, serve solo a far scattare la regola.
import tempfile

percorso = tempfile.mktemp()
print(percorso)
