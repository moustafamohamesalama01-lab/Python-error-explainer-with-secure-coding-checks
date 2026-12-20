"""Test per --quiz, --progressi e --impara."""

import json
import os
import random
import subprocess
import sys
import tempfile
import unittest

QUI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, QUI)

import progressi
import quiz
import sicurezza
from errori import SPIEGAZIONI
from regole_sicurezza import REGOLE


def codici(voci):
    return [v["codice"] if isinstance(v, dict) else v for v in voci]


class ConProgressiTemporanei(unittest.TestCase):
    def setUp(self):
        self.cartella = tempfile.TemporaryDirectory()
        self.file = os.path.join(self.cartella.name, "p.json")
        self.vecchio = os.environ.get("SPIEGA_ERRORE_PROGRESSI")
        os.environ["SPIEGA_ERRORE_PROGRESSI"] = self.file

    def tearDown(self):
        if self.vecchio is None:
            os.environ.pop("SPIEGA_ERRORE_PROGRESSI", None)
        else:
            os.environ["SPIEGA_ERRORE_PROGRESSI"] = self.vecchio
        self.cartella.cleanup()


class TestDatiDelQuiz(unittest.TestCase):
    def test_ogni_esempio_da_davvero_quell_errore(self):
        for tipo, codice in quiz.ESEMPI_ERRORI:
            with self.subTest(tipo=tipo):
                with self.assertRaises(BaseException) as contesto:
                    exec(compile(codice, "<quiz>", "exec"), {})
                self.assertEqual(type(contesto.exception).__name__, tipo)

    def test_ogni_errore_del_quiz_ha_una_spiegazione(self):
        for tipo, _ in quiz.ESEMPI_ERRORI:
            self.assertIn(tipo, SPIEGAZIONI)

    def test_versione_sbagliata_trovata_e_giusta_pulita(self):
        for codice, regola in REGOLE.items():
            with self.subTest(regola=codice):
                self.assertEqual(set(codici(sicurezza.analizza(regola["sbagliato"]))), {codice})
                self.assertEqual(sicurezza.analizza(regola["giusto"]), [])


class TestQuiz(ConProgressiTemporanei):
    def esegui(self, risposte, domande=4, seme=1):
        risposte = iter(risposte)
        uscita = []

        def leggi(_):
            try:
                return next(risposte)
            except StopIteration:
                raise EOFError

        risultato = quiz.esegui_quiz(domande, random.Random(seme), leggi, uscita.append)
        return risultato, "\n".join(uscita)

    def test_quiz_completo(self):
        (giuste, fatte), testo = self.esegui(["1", "1", "1", "1"])
        self.assertEqual(fatte, 4)
        self.assertLessEqual(giuste, fatte)
        self.assertIn("Risposte giuste:", testo)

    def test_risposta_non_valida_si_richiede(self):
        (_, fatte), _ = self.esegui(["x", "99", "0", "1", ""], domande=1)
        self.assertEqual(fatte, 1)

    def test_invio_esce(self):
        (_, fatte), testo = self.esegui([""], domande=3)
        self.assertEqual(fatte, 0)
        self.assertIn("interrotto", testo)

    def test_stdin_chiuso(self):
        (_, fatte), _ = self.esegui([], domande=3)
        self.assertEqual(fatte, 0)

    def test_registra_i_progressi(self):
        self.esegui(["1", "1"], domande=2)
        dati = progressi.carica()
        self.assertEqual(sum(v["giuste"] + v["sbagliate"] for v in dati.values()), 2)

    def test_la_risposta_giusta_viene_riconosciuta(self):
        # Provo ogni posizione possibile: esattamente una è giusta, per ogni domanda.
        for seme in range(8):
            esiti = []
            for risposta in "1234":
                (giuste, fatte), _ = self.esegui([risposta], domande=1, seme=seme)
                if fatte:
                    esiti.append(giuste)
            self.assertEqual(sum(esiti), 1)


class TestProgressi(ConProgressiTemporanei):
    def test_vuoto(self):
        self.assertEqual(progressi.carica(), {})
        self.assertIn("Ancora nessun progresso", progressi.testo_progressi())

    def test_registra_e_conta(self):
        progressi.registra("IndexError", False)
        progressi.registra("IndexError", False)
        progressi.registra("IndexError", True)
        self.assertEqual(progressi.carica()["IndexError"], {"giuste": 1, "sbagliate": 2})
        self.assertEqual(progressi.da_ripassare("IndexError"), 1)
        self.assertEqual(progressi.da_ripassare("Mai visto"), 0)
        self.assertIn("Da ripassare: IndexError", progressi.testo_progressi())

    def test_file_rovinato_non_rompe_niente(self):
        cattivi = [
            "non è json", "[]", "5", "null", '{"a": 5}', '{"a": {"giuste": -1, "sbagliate": 0}}',
            '{"a": {"giuste": true, "sbagliate": 0}}', '{"a": {"giuste": "x"}}', "",
            '{"a": {"giuste": 1.5, "sbagliate": 0}}',
        ]
        for contenuto in cattivi:
            with self.subTest(contenuto=contenuto):
                with open(self.file, "w", encoding="utf-8") as f:
                    f.write(contenuto)
                self.assertEqual(progressi.carica(), {})
                self.assertIsInstance(progressi.testo_progressi(), str)
                self.assertTrue(progressi.registra("X", True))
                self.assertEqual(progressi.carica(), {"X": {"giuste": 1, "sbagliate": 0}})

    def test_percorso_non_scrivibile(self):
        os.environ["SPIEGA_ERRORE_PROGRESSI"] = os.path.join(self.cartella.name, "manca", "p.json")
        self.assertFalse(progressi.registra("X", True))  # niente crash

    def test_file_e_una_cartella(self):
        os.mkdir(self.file)
        self.assertEqual(progressi.carica(), {})
        self.assertFalse(progressi.registra("X", True))

    def test_il_file_e_json_leggibile(self):
        progressi.registra("NameError", True)
        with open(self.file, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["NameError"]["giuste"], 1)


class TestDaTerminale(ConProgressiTemporanei):
    def lancia(self, *argomenti, stdin=""):
        ambiente = dict(os.environ, PYTHONIOENCODING="utf-8")
        return subprocess.run(
            [sys.executable, os.path.join(QUI, "spiega_errore.py"), *argomenti],
            input=stdin, capture_output=True, text=True, encoding="utf-8", env=ambiente, timeout=60,
        )

    def test_progressi_vuoti(self):
        r = self.lancia("--progressi")
        self.assertEqual(r.returncode, 0)
        self.assertIn("Ancora nessun progresso", r.stdout)

    def test_quiz_con_stdin_vuoto(self):
        r = self.lancia("--quiz")
        self.assertEqual(r.returncode, 0)
        self.assertIn("Quiz interrotto", r.stdout)
        self.assertNotIn("Traceback", r.stderr)

    def test_quiz_completo(self):
        r = self.lancia("--quiz", stdin="1\n" * 40)
        self.assertEqual(r.returncode, 0)
        self.assertIn("Risposte giuste:", r.stdout)

    def test_impara_chiede_prima_di_spiegare(self):
        with tempfile.TemporaryDirectory() as cartella:
            programma = os.path.join(cartella, "p.py")
            with open(programma, "w", encoding="utf-8") as f:
                f.write("x = [1]\nprint(x[5])\n")
            r = self.lancia("--impara", programma, stdin="\n1\nn\n")
        self.assertEqual(r.returncode, 1)
        self.assertLess(r.stdout.index("prova tu"), r.stdout.index("Stai chiedendo una posizione"))
        self.assertEqual(progressi.carica()["IndexError"], {"giuste": 0, "sbagliate": 1})

    def test_impara_senza_risposte_non_crasha(self):
        with tempfile.TemporaryDirectory() as cartella:
            programma = os.path.join(cartella, "p.py")
            with open(programma, "w", encoding="utf-8") as f:
                f.write("print(10 / 0)\n")
            r = self.lancia("--impara", programma)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("Traceback (most recent call last):\n  File \"" + QUI, r.stderr)
        self.assertEqual(progressi.carica(), {})

    def test_impara_senza_errori(self):
        with tempfile.TemporaryDirectory() as cartella:
            programma = os.path.join(cartella, "p.py")
            with open(programma, "w", encoding="utf-8") as f:
                f.write("print('ok')\n")
            r = self.lancia("--impara", programma)
        self.assertEqual(r.returncode, 0)
        self.assertIn("Nessun errore", r.stdout)


class TestCasiDifficili(ConProgressiTemporanei):
    def test_json_annidato_non_crasha(self):
        with open(self.file, "w", encoding="utf-8") as f:
            f.write("[" * 200000)
        self.assertEqual(progressi.carica(), {})

    def test_numeri_enormi_ignorati(self):
        with open(self.file, "w", encoding="utf-8") as f:
            f.write('{"a": {"giuste": 1' + "0" * 5000 + ', "sbagliate": 0}}')
        self.assertEqual(progressi.carica(), {})
        self.assertIsInstance(progressi.testo_progressi(), str)

    def test_nessun_file_provvisorio_resta(self):
        progressi.registra("X", True)
        os.remove(self.file)
        os.mkdir(self.file)
        self.assertFalse(progressi.registra("X", True))
        self.assertEqual(sorted(os.listdir(self.cartella.name)), ["p.json"])

    def test_scritture_insieme_non_rompono_il_file(self):
        import threading

        def scrivi():
            for _ in range(30):
                progressi.registra("X", True)

        fili = [threading.Thread(target=scrivi) for _ in range(4)]
        for f in fili:
            f.start()
        for f in fili:
            f.join()
        with open(self.file, encoding="utf-8") as f:
            json.load(f)  # deve restare un JSON valido

    def test_cifre_in_apice_non_crashano(self):
        risposte = iter(["\u00b2", "1"])
        (_, fatte) = quiz.esegui_quiz(1, random.Random(1), lambda _: next(risposte), lambda *a: None)
        self.assertEqual(fatte, 1)

    def test_indentation_error_senza_syntax_error_tra_le_scelte(self):
        for seme in range(200):
            uscita = []
            rng = random.Random(seme)
            quiz.domanda_errore(rng, lambda _: "", uscita.append)
            testo = "\n".join(uscita)
            if "def saluta" in testo:
                self.assertNotIn("SyntaxError", testo)

    def test_stdin_chiuso_del_tutto(self):
        r = subprocess.run(
            [sys.executable, os.path.join(QUI, "spiega_errore.py"), "--quiz"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(r.returncode, 0)


class TestCorrezioniDellaRevisione(unittest.TestCase):
    def test_a_capo_con_solo_cr(self):
        self.assertEqual(codici(sicurezza.analizza("a = 1\r\reval(a)")), ["SEC001"])
        self.assertEqual(sicurezza.analizza("a = 1\r\reval(a)")[0]["riga"], 3)

    def test_caratteri_di_controllo_non_arrivano_allo_schermo(self):
        problema = {"codice": "SEC001", "riga": 1, "testo_riga": "eval(x) # \x1b[2K\x1b[8m"}
        testo = sicurezza.testo_problema(problema)
        self.assertNotIn("\x1b", testo)

    def test_asyncio_debug_non_e_flask(self):
        self.assertEqual(sicurezza.analizza("import asyncio\nasyncio.run(main(), debug=True)\n"), [])

    def test_nuovi_casi_trovati(self):
        casi = {
            "SEC007": "import yaml\nyaml.unsafe_load(f)\n",
            "SEC011": "app.debug = True\n",
            "SEC018": "s.bind(('', 5000))\n",
            "SEC015": "import ssl\nssl._create_default_https_context = ssl._create_unverified_context\n",
        }
        for codice, testo in casi.items():
            with self.subTest(codice=codice):
                self.assertEqual(codici(sicurezza.analizza(testo)), [codice])

    def test_variabile_debug_non_e_flask(self):
        self.assertEqual(sicurezza.analizza("debug = True\n"), [])

    def test_codice_di_uscita_sempre_valido(self):
        import spiega_errore
        self.assertEqual(spiega_errore.codice_di_uscita(0xC0000005), 1)
        self.assertEqual(spiega_errore.codice_di_uscita(-1), 1)
        self.assertEqual(spiega_errore.codice_di_uscita(2), 2)

    def test_scelta_con_cifre_in_apice_non_crasha(self):
        r = subprocess.run(
            [sys.executable, os.path.join(QUI, "spiega_errore.py"), "--sicurezza",
             os.path.join(QUI, "esempi", "esempio_SEC001.py")],
            input="\u00b2\n1\n", capture_output=True, text=True, encoding="utf-8", timeout=60,
        )
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)


if __name__ == "__main__":
    unittest.main()
