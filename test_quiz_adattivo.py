import os, random, tempfile, unittest
import progressi, quiz


class TestQuizAdattivo(unittest.TestCase):
    def test_argomento_sbagliato_esce_di_piu(self):
        with tempfile.TemporaryDirectory() as d:
            vecchio = os.environ.get("SPIEGA_ERRORE_PROGRESSI")
            os.environ["SPIEGA_ERRORE_PROGRESSI"] = os.path.join(d, "p.json")
            try:
                for _ in range(3):
                    progressi.registra("b", False)
                rng = random.Random(1)
                scelti = [quiz.scegli_adattivo(rng, ["a", "b", "c"]) for _ in range(900)]
            finally:
                if vecchio is None:
                    del os.environ["SPIEGA_ERRORE_PROGRESSI"]
                else:
                    os.environ["SPIEGA_ERRORE_PROGRESSI"] = vecchio
        self.assertGreater(scelti.count("b"), 600)
        self.assertGreater(scelti.count("a"), 0)


if __name__ == "__main__":
    unittest.main()
