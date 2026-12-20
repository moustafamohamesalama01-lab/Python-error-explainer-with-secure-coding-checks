# Insicuro: pickle.load puo' eseguire codice arbitrario durante la deserializzazione.
# Il file non viene mai eseguito, serve solo a far scattare la regola.
import pickle

with open("dati.bin", "rb") as f:
    dati = pickle.load(f)
print(dati)
