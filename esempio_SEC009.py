# Insicuro: la query e' costruita con una f-string, rischio di SQL injection.
# Il nome e' finto e innocuo, serve solo a far scattare la regola.
import sqlite3

conn = sqlite3.connect("db.sqlite")
cur = conn.cursor()
nome = "Ali"
cur.execute(f"SELECT * FROM utenti WHERE nome = '{nome}'")
