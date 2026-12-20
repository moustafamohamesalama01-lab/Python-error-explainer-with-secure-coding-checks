# Esempio insicuro: l'errore viene ignorato in silenzio
# (blocco try/except con solo pass nel corpo dell'except)
try:
    numero = int("abc")
except ValueError:
    pass
