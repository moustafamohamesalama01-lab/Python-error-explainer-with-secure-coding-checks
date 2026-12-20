import unittest

from errori import SPIEGAZIONI
from spiega_errore import leggi_errore, testo_spiegazione


class TestSpiegaErrore(unittest.TestCase):
    def test_leggi_errore_semplice(self):
        errore = "Traceback...\nNameError: name 'x' is not defined\n"
        self.assertEqual(
            leggi_errore(errore), ("NameError", "NameError: name 'x' is not defined")
        )

    def test_toglie_did_you_mean(self):
        errore = "NameError: name 'nome' is not defined. Did you mean: 'None'?\n"
        _, riga = leggi_errore(errore)
        self.assertNotIn("Did you mean", riga)

    def test_errore_sconosciuto(self):
        self.assertIsNone(testo_spiegazione("ErroreInventato"))

    def test_ogni_errore_ha_se_e_come(self):
        for tipo, info in SPIEGAZIONI.items():
            self.assertTrue(info["cosa"], tipo)
            self.assertTrue(info["opzioni"], tipo)
            for opzione in info["opzioni"]:
                self.assertTrue(opzione["se"], tipo)
                self.assertTrue(opzione["come"], tipo)

    def test_scritte_normali_non_sono_errori(self):
        self.assertIsNone(leggi_errore("WARNING:root:attenzione\n"))
        self.assertIsNone(leggi_errore("\n"))
        self.assertIsNone(leggi_errore(""))
        self.assertIsNone(leggi_errore("ciao a tutti\n"))

    def test_trova_l_eccezione_anche_con_note_dopo(self):
        errore = "Traceback (most recent call last):\nKeyError: 'a'\n  nota aggiunta\n"
        self.assertEqual(leggi_errore(errore)[0], "KeyError")

    def test_gruppo_di_eccezioni(self):
        errore = (
            "  + Exception Group Traceback (most recent call last):\n"
            "  | ExceptionGroup: x (1 sub-exception)\n"
            "  +-+---------------- 1 ----------------\n"
            "    | ValueError: 1\n"
            "    +------------------------------------\n"
        )
        self.assertEqual(leggi_errore(errore)[0], "ValueError")

    def test_ctrl_c(self):
        self.assertEqual(leggi_errore("Traceback...\nKeyboardInterrupt\n")[0], "KeyboardInterrupt")


if __name__ == "__main__":
    unittest.main()
