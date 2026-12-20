# Insicuro: yaml.load senza Loader puo' costruire oggetti Python arbitrari.
# Il testo e' finto e innocuo, serve solo a far scattare la regola.
import yaml

testo = "a: 1"
dati = yaml.load(testo)
print(dati)
