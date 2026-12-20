import glob
import os
import unittest

import sicurezza
from regole_sicurezza import REGOLE


CARTELLA = os.path.dirname(os.path.abspath(__file__))
ESEMPI = os.path.join(CARTELLA, "esempi")


def codici(testo):
    return [p["codice"] for p in sicurezza.analizza(testo)]


class TestEsempi(unittest.TestCase):
    def test_ogni_esempio_fa_scattare_solo_la_sua_regola(self):
        file_esempi = sorted(glob.glob(os.path.join(ESEMPI, "esempio_SEC*.py")))
        self.assertEqual(len(file_esempi), len(REGOLE))
        for percorso in file_esempi:
            atteso = os.path.basename(percorso)[8:14]
            with self.subTest(percorso):
                trovati = [p["codice"] for p in sicurezza.analizza_file(percorso)]
                self.assertEqual(trovati, [atteso])

    def test_esempio_sicuro_non_scatta_niente(self):
        self.assertEqual(sicurezza.analizza_file(os.path.join(ESEMPI, "esempio_sicuro.py")), [])


class TestNiente(unittest.TestCase):
    """Casi che sono sicuri: NON devono dare allarmi falsi."""

    def test_password_vuota_o_corta(self):
        self.assertEqual(codici('password = ""'), [])
        self.assertEqual(codici('token = "abc"'), [])

    def test_segreto_da_variabile_ambiente(self):
        self.assertEqual(codici('import os\ntoken = os.environ["TOKEN"]'), [])

    def test_subprocess_senza_shell(self):
        self.assertEqual(codici('import subprocess\nsubprocess.run(["ls"], shell=False)'), [])

    def test_yaml_con_loader_sicuro(self):
        self.assertEqual(codici("import yaml\nyaml.load(t, Loader=yaml.SafeLoader)"), [])
        self.assertEqual(codici("import yaml\nyaml.safe_load(t)"), [])

    def test_query_con_parametri(self):
        self.assertEqual(codici('cur.execute("SELECT * FROM t WHERE a = ?", (a,))'), [])

    def test_random_per_un_dado(self):
        self.assertEqual(codici("import random\ndado = random.randint(1, 6)"), [])

    def test_flask_debug_dinamico(self):
        self.assertEqual(codici("app.run(debug=modo_debug)"), [])


class TestSiTrova(unittest.TestCase):
    def test_yaml_load_con_loader_pericoloso(self):
        self.assertEqual(codici("import yaml\nyaml.load(t, Loader=yaml.Loader)"), ["SEC007"])

    def test_yaml_load_senza_loader(self):
        self.assertEqual(codici("import yaml\nyaml.load(t)"), ["SEC007"])

    def test_query_con_piu(self):
        self.assertEqual(codici('cur.execute("SELECT * FROM t WHERE a = " + a)'), ["SEC009"])

    def test_query_con_format(self):
        self.assertEqual(codici('cur.execute("SELECT {}".format(a))'), ["SEC009"])

    def test_query_con_percento(self):
        self.assertEqual(codici('cur.execute("SELECT %s" % a)'), ["SEC009"])

    def test_numero_di_riga(self):
        trovati = sicurezza.analizza("a = 1\nb = 2\neval('1')\n")
        self.assertEqual(trovati[0]["riga"], 3)

    def test_errore_di_sintassi(self):
        with self.assertRaises(SyntaxError):
            sicurezza.analizza("if x\n    pass")


class TestRegole(unittest.TestCase):
    def test_testo_problema_contiene_cwe(self):
        problema = sicurezza.analizza("eval('1')")[0]
        testo = sicurezza.testo_problema(problema)
        self.assertIn("CWE-95", testo)
        self.assertIn("Riga 1", testo)

    def test_formato_delle_regole(self):
        for codice, regola in REGOLE.items():
            with self.subTest(codice):
                self.assertTrue(regola["cwe"].startswith("CWE-"))
                self.assertIn(regola["gravita"], ("alta", "media", "bassa"))
                self.assertGreaterEqual(len(regola["opzioni"]), 2)
                compile(regola["giusto"], codice, "exec")
                compile(regola["sbagliato"], codice, "exec")


class TestNuoveRegole(unittest.TestCase):
    """SEC013-SEC019 e capire gli import."""

    def test_defusedxml_non_scatta(self):
        self.assertEqual(codici("import defusedxml.ElementTree as ET\nET.fromstring(t)"), [])

    def test_xml_standard_scatta_con_alias(self):
        self.assertEqual(codici("import xml.etree.ElementTree as ET\nET.fromstring(t)"), ["SEC013"])
        self.assertEqual(codici("from xml.etree import ElementTree\nElementTree.parse(f)"), ["SEC013"])
        self.assertEqual(codici("from xml.dom import minidom\nminidom.parseString(t)"), ["SEC013"])

    def test_import_from_e_alias_sulle_vecchie_regole(self):
        self.assertEqual(codici('from subprocess import run\nrun("ls", shell=True)'), ["SEC003"])
        self.assertEqual(codici('import subprocess as sp\nsp.run("ls", shell=True)'), ["SEC003"])
        self.assertEqual(codici('from os import system\nsystem("ls")'), ["SEC004"])
        self.assertEqual(codici("from hashlib import md5\nmd5(b'a')"), ["SEC006"])
        self.assertEqual(codici("from random import choice\ntoken = choice('ab')"), ["SEC010"])

    def test_ecb_si_gcm_no(self):
        self.assertEqual(codici("AES.new(k, AES.MODE_ECB)"), ["SEC014"])
        self.assertEqual(codici("AES.new(k, AES.MODE_GCM)"), [])

    def test_ssl(self):
        self.assertEqual(codici("ctx.verify_mode = ssl.CERT_NONE"), ["SEC015"])
        self.assertEqual(codici("ctx.check_hostname = False"), ["SEC015"])
        self.assertEqual(codici("ctx.check_hostname = True"), [])
        self.assertEqual(codici("import ssl\nssl._create_unverified_context()"), ["SEC015"])

    def test_extractall(self):
        self.assertEqual(codici("a.extractall('x')"), ["SEC016"])
        self.assertEqual(codici("a.extractall('x', filter='data')"), [])

    def test_except_pass(self):
        self.assertEqual(codici("try:\n    a()\nexcept ValueError:\n    pass"), ["SEC017"])
        self.assertEqual(codici("try:\n    a()\nexcept ValueError:\n    log()\n    pass"), [])
        self.assertEqual(codici("try:\n    a()\nexcept ValueError:\n    raise"), [])

    def test_host_aperto(self):
        self.assertEqual(codici("app.run(host='0.0.0.0')"), ["SEC018"])
        self.assertEqual(codici("s.bind(('0.0.0.0', 80))"), ["SEC018"])
        self.assertEqual(codici("app.run(host='127.0.0.1')"), [])
        self.assertEqual(codici("s.bind(('127.0.0.1', 80))"), [])

    def test_debug_django(self):
        self.assertEqual(codici("DEBUG = True"), ["SEC019"])
        self.assertEqual(codici("DEBUG = False"), [])
        self.assertEqual(codici("debug = True"), [])


class TestMenoFalsiAllarmi(unittest.TestCase):
    def test_nomi_che_non_sono_segreti(self):
        self.assertEqual(codici('token_type = "Bearer"'), [])
        self.assertEqual(codici('token_endpoint = "https_endpoint"'), [])
        self.assertEqual(codici("jsonnet_token = r'[^\\W\\d]\\w*'"), [])
        self.assertEqual(codici('messaggio_password = "inserisci la password"'), [])

    def test_nomi_che_sono_segreti(self):
        self.assertEqual(codici('db_password = "ciao12345"'), ["SEC005"])
        self.assertEqual(codici('client_secret = "abcdef123"'), ["SEC005"])
        self.assertEqual(codici('API_KEY = "abcdef123"'), ["SEC005"])

    def test_nessun_avviso_di_python(self):
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            sicurezza.analizza('x = "\\d"\neval("1")')


class TestRevisione(unittest.TestCase):
    """Casi trovati dalla revisione del codice."""

    def test_query_in_una_variabile(self):
        self.assertEqual(codici('q = f"SELECT * FROM t WHERE a = {x}"\ncur.execute(q)'), ["SEC009"])
        self.assertEqual(codici('q = "SELECT " + x\ncur.execute(q)'), ["SEC009"])
        self.assertEqual(codici('q = "SELECT * FROM t WHERE a = ?"\ncur.execute(q, (x,))'), [])

    def test_executemany_e_executescript(self):
        self.assertEqual(codici('cur.executemany(f"INSERT INTO t VALUES ({x})", righe)'), ["SEC009"])
        self.assertEqual(codici('cur.executescript("DROP " + x)'), ["SEC009"])

    def test_testi_costanti_non_sono_query_costruite(self):
        self.assertEqual(codici('cur.execute("SELECT " + "1")'), [])
        self.assertEqual(codici('cur.execute(f"SELECT 1")'), [])

    def test_shell_uguale_uno(self):
        self.assertEqual(codici('import subprocess\nsubprocess.run("ls", shell=1)'), ["SEC003"])

    def test_altri_modi_di_usare_la_shell(self):
        self.assertEqual(codici('import os\nos.popen("ls")'), ["SEC004"])
        self.assertEqual(codici('import subprocess\nsubprocess.getoutput("ls")'), ["SEC004"])

    def test_segreti_negli_argomenti_e_nei_dizionari(self):
        self.assertEqual(codici('connect(password="hunter2222")'), ["SEC005"])
        self.assertEqual(codici('x = {"password": "hunter2222"}'), ["SEC005"])
        self.assertEqual(codici('user, password = "mario", "segreto123"'), ["SEC005"])
        self.assertEqual(codici('config["password"] = "hunter2222"'), ["SEC005"])
        self.assertEqual(codici('connect(password=leggi_password())'), [])
        self.assertEqual(codici('x = {"password": ""}'), [])

    def test_riga_giusta_per_il_dizionario(self):
        trovati = sicurezza.analizza('x = {\n    "a": 1,\n    "password": "hunter2222",\n}')
        self.assertEqual(trovati[0]["riga"], 3)

    def test_debug_con_parentesi_quadre(self):
        self.assertEqual(codici('app.config["DEBUG"] = True'), ["SEC019"])

    def test_hashlib_new(self):
        self.assertEqual(codici('import hashlib\nhashlib.new("MD5")'), ["SEC006"])
        self.assertEqual(codici('import hashlib\nhashlib.new("sha256")'), [])

    def test_usedforsecurity_false(self):
        self.assertEqual(codici('import hashlib\nhashlib.md5(b"x", usedforsecurity=False)'), [])

    def test_yaml_loader_con_alias(self):
        self.assertEqual(
            codici("from yaml import load, CSafeLoader as Loader\nload(f, Loader=Loader)"), []
        )

    def test_riga_giusta_con_form_feed(self):
        trovati = sicurezza.analizza("a = 1\n\x0c\nimport os\nos.system('x')\n")
        self.assertIn("os.system", trovati[0]["testo_riga"])

    def test_riga_con_cr_lf(self):
        trovati = sicurezza.analizza("import os\r\nos.system('x')\r\n")
        self.assertEqual(trovati[0]["testo_riga"], "os.system('x')")


class TestSecondaRevisione(unittest.TestCase):
    """Casi trovati dalla seconda revisione."""

    def test_query_riassegnata_con_valore_sicuro(self):
        codice = (
            'query = "SELECT * FROM t WHERE a = \'%s\'" % nome\n'
            'query = "SELECT * FROM t WHERE a = ?"\n'
            "cur.execute(query, (nome,))"
        )
        self.assertEqual(codici(codice), [])

    def test_stesso_nome_in_un_altra_funzione(self):
        codice = (
            "def g(col):\n"
            '    sql = "SELECT " + col\n'
            "    return sql\n"
            "def f(sql):\n"
            "    cur.execute(sql, (1,))"
        )
        self.assertEqual(codici(codice), [])

    def test_query_costruita_in_una_funzione(self):
        codice = (
            "def f(col):\n"
            '    sql = "SELECT " + col\n'
            "    cur.execute(sql)"
        )
        self.assertEqual(codici(codice), ["SEC009"])

    def test_query_costruita_a_pezzi(self):
        codice = (
            'q = "SELECT * FROM t WHERE 1=1"\n'
            "q += \" AND a='\" + x + \"'\"\n"
            "cur.execute(q)"
        )
        self.assertEqual(codici(codice), ["SEC009"])

    def test_nessun_doppione(self):
        self.assertEqual(codici('password = secret = "abcdefgh"'), ["SEC005"])
        self.assertEqual(len(sicurezza.analizza('f(password="abcdefgh", token="abcdefgh")')), 1)

    def test_testo_uguale_al_nome(self):
        self.assertEqual(codici('RESET_PASSWORD = "reset_password"'), [])
        self.assertEqual(codici('password = "password123"'), ["SEC005"])

    def test_system_random_e_sicuro(self):
        self.assertEqual(codici("import random\ntoken = random.SystemRandom().choice('ab')"), [])

    def test_tuple_annidate_e_fstring_senza_segnaposto(self):
        self.assertEqual(codici('x, (password, y) = 1, ("abcdefgh", 2)'), ["SEC005"])
        self.assertEqual(codici('password = f"abcdefgh"'), ["SEC005"])
        self.assertEqual(codici('password = f"abc{x}"'), [])

    def test_hashlib_new_con_nome(self):
        self.assertEqual(codici('import hashlib\nhashlib.new(name="md5")'), ["SEC006"])


class TestCatalogo(unittest.TestCase):
    def test_elenco_ha_tutte_le_regole(self):
        elenco = sicurezza.elenco_regole()
        for codice in REGOLE:
            self.assertIn(codice, elenco)

    def test_testo_regola(self):
        self.assertIn("CWE-89", sicurezza.testo_regola("sec009"))
        self.assertIsNone(sicurezza.testo_regola("SEC999"))


if __name__ == "__main__":
    unittest.main()
