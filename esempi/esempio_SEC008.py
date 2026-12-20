# Insicuro: verify=False disattiva la verifica del certificato TLS.
# L'indirizzo e' fisso e innocuo, serve solo a far scattare la regola.
import requests

risposta = requests.get("https://example.com", verify=False)
print(risposta.status_code)
