# Insicuro: os.system invoca la shell, rischio di command injection.
# Il comando e' fisso e innocuo, serve solo a far scattare la regola.
import os

os.system("echo ciao")
