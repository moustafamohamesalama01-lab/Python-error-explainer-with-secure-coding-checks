import os
import subprocess
import sys
import unittest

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
    def test_risultati_solo_dopo_la_risposta(self):
        uscita, prima, dopo = prova("8")
        self.assertEqual(uscita, 0)
        self.assertNotIn("12", prima)
        self.assertIn("12", dopo)
        self.assertIn("len(voti)", dopo)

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

    def test_uscita(self):
        self.assertEqual(len(self.intento("")), 1)


if __name__ == "__main__":
    unittest.main()
