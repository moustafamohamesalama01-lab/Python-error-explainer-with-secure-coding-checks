"""Prove del programma da riga di comando, come lo userebbe una persona."""

import os
import subprocess
import sys
import tempfile
import time
import unittest

CARTELLA = os.path.dirname(os.path.abspath(__file__))
PROGRAMMA = os.path.join(CARTELLA, "spiega_errore.py")
ESEMPI = os.path.join(CARTELLA, "esempi")
POSIX = os.name == "posix"


def lancia(*argomenti, input_testo=""):
    return subprocess.run(
        [sys.executable, PROGRAMMA, *argomenti],
        input=input_testo,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


class ProvaConFile(unittest.TestCase):
    def setUp(self):
        self.cartella = tempfile.TemporaryDirectory()
        self.addCleanup(self.cartella.cleanup)

    def scrivi(self, nome, testo, binario=False):
        percorso = os.path.join(self.cartella.name, nome)
        modo, kw = ("wb", {}) if binario else ("w", {"encoding": "utf-8"})
        with open(percorso, modo, **kw) as f:
            f.write(testo)
        return percorso


class TestSicurezzaDaTerminale(ProvaConFile):
    def test_trova_un_problema(self):
        r = lancia("--sicurezza", os.path.join(ESEMPI, "esempio_SEC001.py"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("SEC001", r.stdout)
        self.assertIn("Trovato 1 problema", r.stdout)

    def test_file_sicuro(self):
        r = lancia("--sicurezza", os.path.join(ESEMPI, "esempio_sicuro.py"))
        self.assertEqual(r.returncode, 0)

    def test_scelta_di_un_caso(self):
        r = lancia("--sicurezza", os.path.join(ESEMPI, "esempio_SEC009.py"), input_testo="1\n")
        self.assertIn("Come si risolve", r.stdout)

    def test_non_esegue_il_codice(self):
        segno = os.path.join(self.cartella.name, "creato.txt")
        percorso = self.scrivi("pericoloso.py", f"open({segno!r}, 'w').write('x')\neval('1')\n")
        lancia("--sicurezza", percorso)
        self.assertFalse(os.path.exists(segno))

    def test_file_che_non_esiste(self):
        r = lancia("--sicurezza", os.path.join(self.cartella.name, "non_c_e.py"))
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("Traceback", r.stderr)

    def test_cartella_al_posto_del_file(self):
        r = lancia("--sicurezza", self.cartella.name)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("Traceback", r.stderr)

    def test_file_binario_vuoto_e_con_bom(self):
        binario = self.scrivi("b.py", b"\xff\xfe\x00bad", binario=True)
        r = lancia("--sicurezza", binario)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("Traceback", r.stderr)
        vuoto = self.scrivi("v.py", "")
        self.assertEqual(lancia("--sicurezza", vuoto).returncode, 0)
        bom = self.scrivi("bom.py", b"\xef\xbb\xbfeval('1')\n", binario=True)
        self.assertEqual(lancia("--sicurezza", bom).returncode, 2)

    def test_codifica_dichiarata_strana(self):
        percorso = self.scrivi("rot.py", "# coding: rot13\nvaag(1)\n")
        r = lancia("--sicurezza", percorso)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("Traceback", r.stderr)

    def test_errore_di_sintassi(self):
        r = lancia("--sicurezza", self.scrivi("s.py", "if x\n"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("riga 1", r.stdout)

    def test_file_molto_annidato_non_fa_crash(self):
        percorso = self.scrivi("a.py", "a" + ".b" * 60000 + "()\n")
        r = lancia("--sicurezza", percorso)
        self.assertNotIn("Traceback", r.stderr)

    def test_percorso_con_spazi_e_accenti(self):
        percorso = self.scrivi("caffè con spazi.py", "eval('1')\n")
        self.assertEqual(lancia("--sicurezza", percorso).returncode, 2)

    def test_riga_con_emoji(self):
        percorso = self.scrivi("e.py", "x = '\U0001f600'\neval('1')\n")
        self.assertEqual(lancia("--sicurezza", percorso).returncode, 2)

    def test_ctrl_c_alla_domanda_non_fa_traceback(self):
        # Senza terminale l'input finisce subito (EOF): stessa strada di Ctrl+C.
        r = lancia("--sicurezza", os.path.join(ESEMPI, "esempio_SEC001.py"), input_testo="")
        self.assertNotIn("Traceback", r.stderr)


class TestCatalogo(unittest.TestCase):
    def test_regole_e_spiega(self):
        self.assertEqual(len(lancia("--regole").stdout.strip().splitlines()), 19)
        r = lancia("--spiega", "sec009")
        self.assertEqual(r.returncode, 0)
        self.assertIn("CWE-89", r.stdout)
        self.assertEqual(lancia("--spiega", "SEC999").returncode, 1)

    def test_pipe_chiusa_non_fa_traceback(self):
        comando = [sys.executable, PROGRAMMA, "--spiega", "SEC001"]
        p = subprocess.Popen(comando, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p.stdout.close()  # chi legge se ne va subito, come con "| head"
        errori = p.stderr.read().decode("utf-8", errors="replace")
        p.wait(timeout=60)
        p.stderr.close()
        self.assertNotIn("Traceback", errori)


class TestEsecuzione(ProvaConFile):
    def test_errore_spiegato(self):
        r = lancia(self.scrivi("p.py", "print(nome)\n"), input_testo="2\n")
        self.assertIn("NameError", r.stdout)
        self.assertIn("Come si risolve", r.stdout)

    def test_si_vede_anche_il_messaggio_originale_di_python(self):
        r = lancia(self.scrivi("p.py", "x = 1\nprint(y)\n"))
        self.assertIn("Traceback", r.stderr)
        self.assertIn("line 2", r.stderr)

    def test_l_output_del_programma_si_vede(self):
        r = lancia(self.scrivi("p.py", "print('risultato: 42')\n"))
        self.assertIn("risultato: 42", r.stdout)
        self.assertIn("Nessun errore", r.stdout)

    def test_funziona_con_input(self):
        percorso = self.scrivi("p.py", "n = input('Come ti chiami? ')\nprint('Ciao', n)\n")
        r = lancia(percorso, input_testo="Maria\n")
        self.assertIn("Come ti chiami?", r.stdout)
        self.assertIn("Ciao Maria", r.stdout)

    def test_un_avviso_non_e_un_errore(self):
        percorso = self.scrivi("p.py", "import logging\nlogging.warning('attenzione')\n")
        r = lancia(percorso)
        self.assertIn("Nessun errore", r.stdout)
        self.assertNotIn("Errore trovato", r.stdout)

    def test_stderr_con_solo_a_capo(self):
        r = lancia(self.scrivi("p.py", "import sys\nsys.stderr.write('\\n')\n"))
        self.assertNotIn("Traceback", r.stderr)

    def test_sys_exit_con_messaggio(self):
        r = lancia(self.scrivi("p.py", "import sys\nsys.exit('basta')\n"))
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("Errore trovato", r.stdout)
        self.assertIn("basta", r.stderr)

    def test_errore_con_accenti_nel_nome(self):
        r = lancia(self.scrivi("p.py", "print(variabile_è)\n"))
        self.assertIn("NameError", r.stdout)

    def test_opzioni_sconosciute_non_vanno_a_python(self):
        for argomento in ("-c", "-", "--boh"):
            self.assertIn("Uso:", lancia(argomento).stdout, argomento)

    def test_senza_argomenti(self):
        self.assertIn("Uso:", lancia().stdout)

    def test_processo_lasciato_attivo_non_blocca(self):
        percorso = self.scrivi(
            "p.py",
            "import subprocess, sys\n"
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(8)'])\n"
            "raise ValueError('x')\n",
        )
        inizio = time.time()
        subprocess.run(
            [sys.executable, PROGRAMMA, percorso],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=60,
        )
        self.assertLess(time.time() - inizio, 6)

    @unittest.skipUnless(POSIX, "solo Linux e Mac")
    def test_programma_fermato_con_ctrl_c(self):
        r = lancia(self.scrivi("p.py", "import os, signal\nos.kill(os.getpid(), signal.SIGINT)\n"))
        self.assertIn("Interrotto", r.stdout)
        self.assertEqual(r.returncode, 130)

    @unittest.skipUnless(POSIX, "solo Linux e Mac")
    def test_programma_ucciso_dal_sistema(self):
        r = lancia(self.scrivi("p.py", "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n"))
        self.assertIn("segnale 9", r.stdout)
        self.assertEqual(r.returncode, 137)

    @unittest.skipUnless(sys.version_info >= (3, 11), "ExceptionGroup esiste da Python 3.11")
    def test_gruppo_di_eccezioni(self):
        r = lancia(self.scrivi("p.py", "raise ExceptionGroup('x', [ValueError(1)])\n"))
        self.assertIn("Errore trovato", r.stdout)


if __name__ == "__main__":
    unittest.main()
