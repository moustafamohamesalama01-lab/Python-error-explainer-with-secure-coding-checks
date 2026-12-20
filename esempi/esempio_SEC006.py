# Insicuro: MD5 e' un hash debole e non va usato per la sicurezza.
# Il dato e' finto e innocuo, serve solo a far scattare la regola.
import hashlib

impronta = hashlib.md5(b"ciao")
print(impronta.hexdigest())
