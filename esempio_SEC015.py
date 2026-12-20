# Esempio insicuro: la verifica del certificato TLS viene disattivata
# (verify_mode impostato a ssl.CERT_NONE)
import ssl

contesto = ssl.create_default_context()
contesto.verify_mode = ssl.CERT_NONE
