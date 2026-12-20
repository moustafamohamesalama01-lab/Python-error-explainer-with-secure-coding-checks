# Insicuro: shell=True passa il comando alla shell, rischio di command injection.
# Il comando e' fisso e innocuo, serve solo a far scattare la regola.
import subprocess

subprocess.run("ls", shell=True)
