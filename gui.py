"""Editor grafico: scrivi codice, controllalo, eseguilo con limiti e leggi la spiegazione.

    python gui.py [nome_file.py]

Solo Tkinter (incluso in Python). "Esegui" usa i limiti di limiti.py,
che NON sono una sandbox: esegui solo codice di cui ti fidi.
"""

import os
import subprocess
import sys
import tempfile
import threading
import tokenize
import tkinter as tk
from tkinter import filedialog, messagebox

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from errori import SPIEGAZIONI
import limiti
import sicurezza
import spiega_errore

MASSIMO_TESTO = 20000


def rapporto_sicurezza(codice):
    """Il testo da mostrare dopo il controllo di sicurezza."""
    try:
        problemi = sicurezza.analizza(codice)
    except SyntaxError as errore:
        return f"Errore di sintassi alla riga {errore.lineno}: correggilo prima."
    except (ValueError, RecursionError, MemoryError):
        return "Il codice non si può controllare."
    if not problemi:
        return ("Nessun problema trovato tra quelli che conosco.\n"
                "Questo non vuol dire che il codice sia sicuro.")
    blocchi = []
    for p in problemi:
        regola = sicurezza.REGOLE[p["codice"]]
        righe = [sicurezza.testo_problema(p)]
        righe += [f"    {n}) Come: {o['come']}" for n, o in enumerate(regola["opzioni"], 1)]
        blocchi.append("\n".join(righe))
    return "\n\n".join(blocchi)


def rapporto_esecuzione(codice):
    """Esegue il codice in una cartella provvisoria, con limiti, e spiega l'errore."""
    with tempfile.TemporaryDirectory() as cartella:
        nome = os.path.join(cartella, "programma.py")
        with open(nome, "w", encoding="utf-8") as f:
            f.write(codice)
        # Su file, non in memoria: un programma che stampa senza fine non blocca l'editor.
        with open(os.path.join(cartella, "uscita"), "w+b") as uscita, \
                open(os.path.join(cartella, "errori"), "w+b") as errori:
            try:
                risultato = limiti.esegui_limitato(
                    [sys.executable, nome], secondi=15, cwd=cartella,
                    stdin=subprocess.DEVNULL, stdout=uscita, stderr=errori,
                )
            except limiti.TempoScaduto:
                return "Fermato: il programma ha superato 15 secondi."
            except OSError:
                return "Non riesco ad applicare i limiti: il programma NON è stato eseguito."
            uscita.seek(0)
            errori.seek(0)
            testo = spiega_errore.decodifica(uscita.read(MASSIMO_TESTO))
            errore = spiega_errore.decodifica(errori.read(MASSIMO_TESTO * 5))[-MASSIMO_TESTO:]

    righe = ["Uscita del programma:", testo or "(niente)"]
    if risultato.returncode == 0:
        righe.append("Nessun errore.")
        return "\n".join(righe)
    righe.append(errore)
    trovato = spiega_errore.leggi_errore(errore)
    if trovato is None:
        righe.append(f"Il programma si è fermato (codice {risultato.returncode}).")
    else:
        tipo, riga = trovato
        righe.append("Errore trovato: " + riga)
        if tipo == "EOFError":
            righe.append("Nota: nell'editor input() non riceve testo. Usa il terminale.")
        if tipo in SPIEGAZIONI:
            righe.append(spiega_errore.testo_spiegazione(tipo))
            righe += [f"  {n}) Come: {o['come']}"
                      for n, o in enumerate(SPIEGAZIONI[tipo]["opzioni"], 1)]
    return "\n".join(righe)


class Editor:
    def __init__(self, radice):
        self.radice = radice
        self.file = None
        radice.title("spiega-errore")
        barra = tk.Frame(radice)
        barra.pack(fill="x")
        for testo, comando in (("Apri", self.apri), ("Salva", self.salva),
                               ("Controlla sicurezza", self.controlla),
                               ("Esegui (con limiti)", self.esegui)):
            bottone = tk.Button(barra, text=testo, command=comando)
            bottone.pack(side="left", padx=2, pady=2)
        self.bottone_esegui = bottone
        parti = tk.PanedWindow(radice, orient="vertical")
        parti.pack(fill="both", expand=True)
        self.codice = tk.Text(parti, font=("Consolas", 11), undo=True, height=20, wrap="none")
        self.risultato = tk.Text(parti, font=("Consolas", 10), height=12, wrap="word",
                                 state="disabled")
        parti.add(self.codice, stretch="always")
        parti.add(self.risultato, stretch="always")
        radice.protocol("WM_DELETE_WINDOW", self.chiudi)

    def testo(self):
        return self.codice.get("1.0", "end-1c")

    def mostra(self, testo):
        self.risultato.configure(state="normal")
        self.risultato.delete("1.0", "end")
        self.risultato.insert("1.0", testo)
        self.risultato.configure(state="disabled")

    def scarta_va_bene(self):
        return not self.codice.edit_modified() or messagebox.askyesno(
            "spiega-errore", "Ci sono modifiche non salvate. Le scarto?")

    def carica(self, nome):
        try:
            with tokenize.open(nome) as f:
                testo = f.read()
        except (OSError, SyntaxError, ValueError, LookupError):
            self.mostra("Non riesco ad aprire il file.")
            return
        self.file = nome
        self.codice.delete("1.0", "end")
        self.codice.insert("1.0", testo)
        self.codice.edit_reset()
        self.codice.edit_modified(False)

    def apri(self):
        if self.scarta_va_bene():
            nome = filedialog.askopenfilename(filetypes=[("Python", "*.py"), ("Tutti", "*.*")])
            if nome:
                self.carica(nome)

    def salva(self):
        nome = self.file or filedialog.asksaveasfilename(defaultextension=".py")
        if not nome:
            return
        try:
            # Manteniamo la codifica e gli "a capo" del file che c'era.
            codifica, a_capo = "utf-8", None
            if os.path.exists(nome):
                with open(nome, "rb") as f:
                    codifica, _ = tokenize.detect_encoding(f.readline)
                    f.seek(0)
                    a_capo = "\r\n" if b"\r\n" in f.read() else "\n"
            dati = self.testo()
            dati.encode(codifica)  # se fallisce, il file non viene toccato
            with open(nome, "w", encoding=codifica, newline=a_capo) as f:
                f.write(dati)
        except (OSError, SyntaxError, ValueError, LookupError):
            self.mostra("Non riesco a salvare il file.")
            return
        self.file = nome
        self.codice.edit_modified(False)
        self.mostra("Salvato.")

    def controlla(self):
        self.mostra(rapporto_sicurezza(self.testo()))

    def esegui(self):
        codice = self.testo()
        if not messagebox.askyesno(
                "Eseguire?", "Il programma potrà leggere e modificare i tuoi file e usare "
                "la rete.\nLo hai scritto tu o ti fidi di chi l'ha scritto?"):
            return
        self.bottone_esegui.configure(state="disabled")
        self.mostra("In esecuzione...")
        esito = []
        lavoro = threading.Thread(target=lambda: esito.append(rapporto_esecuzione(codice)),
                                  daemon=True)
        lavoro.start()

        def aspetta():
            if lavoro.is_alive():
                self.radice.after(100, aspetta)
                return
            self.mostra(esito[0] if esito else "Qualcosa è andato storto.")
            self.bottone_esegui.configure(state="normal")

        aspetta()

    def chiudi(self):
        if self.scarta_va_bene():
            self.radice.destroy()


def main():
    radice = tk.Tk()
    editor = Editor(radice)
    if len(sys.argv) > 1:
        editor.carica(sys.argv[1])
    radice.mainloop()


if __name__ == "__main__":
    main()
