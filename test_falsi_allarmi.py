import unittest
from sicurezza import analizza


def codici(programma):
    return [p["codice"] for p in analizza(programma)]


class TestFalsiAllarmi(unittest.TestCase):
    def test_segnaposto(self):
        for v in ("changeme", "<your-token>", "YOUR_API_KEY", "xxxxxxxx", "********"):
            self.assertEqual(codici(f"password = {v!r}"), [], v)

    def test_segreti_veri_restano(self):
        for v in ("s3gret0!", "your_dog_rex", "changeme123"):
            self.assertEqual(codici(f"password = {v!r}"), ["SEC005"], v)

    def test_query_con_numeri(self):
        self.assertEqual(codici("cur.execute(f'select {int(x)}')"), [])
        self.assertEqual(codici("cur.execute(f'select {x}')"), ["SEC009"])
        self.assertEqual(codici("cur.execute(f'select {int(x):{w}}')"), ["SEC009"])


if __name__ == "__main__":
    unittest.main()
