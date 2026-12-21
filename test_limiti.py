import os, sys, tempfile, unittest
import limiti


def prova(codice, **k):
    with tempfile.TemporaryDirectory() as d:
        f = os.path.join(d, "p.py")
        with open(f, "w", encoding="utf-8") as h:
            h.write(codice)
        return limiti.esegui_limitato([sys.executable, f], stdout=-1, stderr=-1, **k)


class TestLimiti(unittest.TestCase):
    def test_programma_normale(self):
        r = prova("print('ok')")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, b"ok"))

    def test_tempo(self):
        with self.assertRaises(limiti.TempoScaduto):
            prova("import time\ntime.sleep(30)", secondi=2)

    @unittest.skipIf(sys.platform == "darwin", "su Mac il limite di memoria può non valere")
    def test_memoria(self):
        r = prova("x = bytearray(600 * 1024 * 1024)\nprint('troppo')", memoria_mb=200)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn(b"troppo", r.stdout)

    def test_segreti_tolti_dall_ambiente(self):
        puliti = limiti.ambiente_pulito({"API_KEY": "a", "GH_TOKEN": "b", "PATH": "c"})
        self.assertEqual(puliti, {"PATH": "c"})


if __name__ == "__main__":
    unittest.main()
