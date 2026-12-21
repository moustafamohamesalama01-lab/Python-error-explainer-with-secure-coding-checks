import os, subprocess, sys, tempfile, unittest

QUI = os.path.dirname(os.path.abspath(__file__))


def lancia(*argomenti, ingresso=""):
    with tempfile.TemporaryDirectory() as d:
        ambiente = dict(os.environ, PYTHONIOENCODING="utf-8",
                        SPIEGA_ERRORE_PROGRESSI=os.path.join(d, "p.json"))
        ambiente.pop("SPIEGA_ERRORE_LANG", None)
        return subprocess.run(
            [sys.executable, os.path.join(QUI, "spiega_errore.py")] + list(argomenti),
            input=ingresso, capture_output=True, encoding="utf-8", env=ambiente,
        ).stdout


class TestInglese(unittest.TestCase):
    def test_regola(self):
        self.assertIn("Why it is dangerous", lancia("--en", "--spiega", "SEC001"))
        self.assertIn("Perché è pericoloso", lancia("--spiega", "SEC001"))

    def test_file(self):
        esempio = os.path.join(QUI, "esempi", "esempio_SEC005.py")
        self.assertIn("Found 1 security problem", lancia("--en", "--sicurezza", esempio))

    def test_errore(self):
        with tempfile.TemporaryDirectory() as d:
            nome = os.path.join(d, "a.py")
            with open(nome, "w") as f:
                f.write("print(1/0)")
            testo = lancia("--en", nome)
        self.assertIn("Error found", testo)
        self.assertIn("If you meant", testo)

    def test_quiz(self):
        self.assertIn("Question 1 of 6", lancia("--en", "--quiz"))


if __name__ == "__main__":
    unittest.main()
