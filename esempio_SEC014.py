# Esempio insicuro: cifratura AES in modalita ECB (AES.MODE_ECB),
# che non nasconde i blocchi uguali: meglio usare una modalita come GCM
from Crypto.Cipher import AES

cifrario = AES.new(b"0123456789abcdef", AES.MODE_ECB)
