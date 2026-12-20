# Insicuro: eval() esegue codice arbitrario se l'input non e' controllato.
# Qui l'espressione e' fissa e innocua, serve solo a far scattare la regola.

risultato = eval("1 + 1")
print(risultato)
