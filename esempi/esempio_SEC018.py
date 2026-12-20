# Esempio insicuro: il server Flask ascolta su tutte le interfacce
# (host="0.0.0.0"), quindi e raggiungibile da qualsiasi rete
from flask import Flask

app = Flask(__name__)
app.run(host="0.0.0.0", port=5000)
