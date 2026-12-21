import os
import subprocess
import sys
import unittest
from unittest.mock import patch

import laboratorio

QUI = os.path.dirname(os.path.abspath(__file__))


def prova(risposta):
    righe = []

    def leggi(domanda):
        righe.append("<domanda>")
        if risposta is None:
            raise EOFError
        return risposta

    uscita = laboratorio.lab_media(leggi=leggi, scrivi=righe.append)
    testo = "\n".join(righe)
    prima, _, dopo = testo.partition("<domanda>")
    return uscita, prima, dopo


class TestLabMedia(unittest.TestCase):
    @patch.dict(os.environ, SPIEGA_ERRORE_LANG="it")
    def test_risultati_solo_dopo_la_risposta(self):
        uscita, prima, dopo = prova("8")
        self.assertEqual(uscita, 0)
        self.assertIn("7.0", prima)
        self.assertNotIn("12", prima)
        self.assertIn("media giusta", dopo)
        self.assertIn("24 / 2", dopo)
        self.assertIn("12.0", dopo)
        self.assertIn("24 / 3 = 8.0", dopo)
        self.assertIn("len(voti)", dopo)

    def test_dividere_per_tre_fallisce_con_quattro_voti(self):
        risposte = iter(["2", "3"])
        righe = []
        laboratorio.scegli_correzione(lambda _: next(risposte), righe.append)
        self.assertIn("[6, 8, 10, 4]", righe[-2])
        self.assertIn("len(voti)", righe[-1])
        self.assertIn("zero", righe[-1])

    def test_invio_e_fine_input(self):
        for risposta in ("", None):
            uscita, _, dopo = prova(risposta)
            self.assertEqual(uscita, 0)
            self.assertNotIn("12", dopo)

    def test_da_terminale_in_inglese(self):
        ambiente = dict(os.environ, PYTHONIOENCODING="utf-8")
        r = subprocess.run(
            [sys.executable, os.path.join(QUI, "spiega_errore.py"), "--en", "--lab", "media"],
            input="12\n", capture_output=True, encoding="utf-8", env=ambiente,
        )
        self.assertEqual(r.returncode, 0)
        self.assertIn("Your prediction is right", r.stdout)

class TestCorrezioniEIntento(unittest.TestCase):
    def test_quale_caso_smentisce(self):
        due, tre, lunghezza = [d for _, d in laboratorio.CORREZIONI]
        self.assertEqual(laboratorio.primo_caso_che_smentisce(due)[0], [6, 8, 10])
        self.assertEqual(laboratorio.primo_caso_che_smentisce(tre)[0], [6, 8, 10, 4])
        self.assertIsNone(laboratorio.primo_caso_che_smentisce(lunghezza))

    def intento(self, *risposte):
        coda, righe = list(risposte), []
        laboratorio.lab_intento(leggi=lambda _: coda.pop(0), scrivi=righe.append)
        return righe

    def test_somma_o_testi_uniti(self):
        self.assertTrue(self.intento("07", "1")[-1].endswith("->  8"))
        self.assertTrue(self.intento("07", "2")[-1].endswith("->  071"))
        self.assertIn("ciao", self.intento("ciao", "1")[-1])

    @patch.dict(os.environ, SPIEGA_ERRORE_LANG="it")
    def test_spiega_i_due_significati_di_piu(self):
        somma = self.intento("7", "1")
        testo = self.intento("7", "2")
        self.assertIn("input() restituisce '7'", somma[1])
        self.assertIn("somma due numeri", somma[-2])
        self.assertIn("unisce i due testi", testo[-2])

    def test_risultato_al_posto_della_scelta(self):
        self.assertIn("--intento", self.intento("7", "8")[-1])
        self.assertNotIn("--intento", self.intento("7", "")[-1])

    def test_uscita(self):
        self.assertEqual(len(self.intento("")), 1)


if __name__ == "__main__":
    unittest.main()
