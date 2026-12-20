# Insicuro: un token generato con random non e' crittograficamente sicuro.
# Il valore e' finto e innocuo, serve solo a far scattare la regola.
import random

token = "".join(random.choice("abcdef") for _ in range(8))
print(token)
