import os, tempfile, unittest
import gui


class TestGui(unittest.TestCase):
    def test_sicurezza(self):
        self.assertIn("SEC001", gui.rapporto_sicurezza("eval(x)"))
        self.assertIn("sintassi", gui.rapporto_sicurezza("if x"))

    def test_esecuzione_spiega_errore(self):
        testo = gui.rapporto_esecuzione("print('ciao')\nprint(1/0)")
        self.assertIn("ciao", testo)
        self.assertIn("ZeroDivisionError", testo)

    def test_salva_mantiene_a_capo(self):
        try:
            radice = gui.tk.Tk()
        except gui.tk.TclError:
            self.skipTest("nessuno schermo")
        radice.withdraw()
        try:
            with tempfile.TemporaryDirectory() as d:
                nome = os.path.join(d, "a.py")
                with open(nome, "wb") as f:
                    f.write(b"x = 1\r\ny = 2\r\n")
                editor = gui.Editor(radice)
                editor.carica(nome)
                editor.salva()
                with open(nome, "rb") as f:
                    self.assertEqual(f.read(), b"x = 1\r\ny = 2\r\n")
        finally:
            radice.destroy()


if __name__ == "__main__":
    unittest.main()
