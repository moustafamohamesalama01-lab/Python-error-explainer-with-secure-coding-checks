# Insicuro: debug=True espone il debugger web e il codice in caso di errore.
# L'app e' finta e innocua, serve solo a far scattare la regola.
from flask import Flask

app = Flask(__name__)
app.run(debug=True)
