"""Controllo di sicurezza: legge il codice SENZA eseguirlo.

Usa il modulo ast di Python per guardare la struttura del codice
e trovare pratiche insicure. Ogni regola ha un codice (SEC001...).
"""

import ast
import re
import tokenize
import warnings

from lingua import regole, t
from regole_sicurezza import REGOLE

# Il nome deve FINIRE così: 'db_password' sì, 'token_type' no.
SUFFISSI_SEGRETI = (
    "password", "passwd", "pwd", "secret", "token",
    "api_key", "apikey", "secret_key", "private_key", "access_key",
)
SUFFISSI_DA_GENERARE_CASUALI = (
    "token", "password", "secret", "otp", "session_id", "session_key", "api_key",
)
# Caratteri che compaiono nelle espressioni regolari e nelle frasi, non nei segreti.
CARATTERI_NON_SEGRETI = set("\\()[]^$| ")
# Solo segnaposto evidenti: "changeme", "<il-tuo-token>", "YOUR_API_KEY", "xxxxxxxx".
SEGNAPOSTO = re.compile(r"(?i)change[-_]?me|<[^<>]*>|your[-_]\w*(key|token|password|secret)([-_]here)?|x{6,}|\*{6,}")

FUNZIONI_SUBPROCESS = ("run", "call", "check_call", "check_output", "Popen")
COMANDI_SHELL = (
    "os.system",
    "os.popen",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
)
NOMI_XML = (
    "xml.etree.ElementTree.fromstring",
    "xml.etree.ElementTree.parse",
    "xml.dom.minidom.parse",
    "xml.dom.minidom.parseString",
)
METODI_SQL = ("execute", "executemany", "executescript")


# ---------- piccoli aiuti per leggere l'albero ----------


def nome_completo(nodo):
    """Da un nodo ast ricava un nome tipo 'os.system' (o None)."""
    if isinstance(nodo, ast.Name):
        return nodo.id
    if isinstance(nodo, ast.Attribute):
        base = nome_completo(nodo.value)
        if base:
            return f"{base}.{nodo.attr}"
    return None


def costruisci_alias(albero):
    """Mappa i nomi importati sul loro nome vero.

    Esempio: 'import xml.etree.ElementTree as ET' dà {'ET': 'xml.etree.ElementTree'},
    'from subprocess import run' dà {'run': 'subprocess.run'}.
    """
    alias = {}
    for nodo in ast.walk(albero):
        if isinstance(nodo, ast.Import):
            for a in nodo.names:
                if a.asname:
                    alias[a.asname] = a.name
        elif isinstance(nodo, ast.ImportFrom) and nodo.module and nodo.level == 0:
            for a in nodo.names:
                alias[a.asname or a.name] = f"{nodo.module}.{a.name}"
    return alias


def risolvi(nodo, alias):
    """Come nome_completo, ma sostituisce i nomi importati con quelli veri."""
    nome = nome_completo(nodo)
    if not nome:
        return None
    primo, _, resto = nome.partition(".")
    if primo in alias:
        return alias[primo] + ("." + resto if resto else "")
    return nome


def keyword(chiamata, nome):
    """Restituisce il valore di un argomento con nome, oppure None."""
    for kw in chiamata.keywords:
        if kw.arg == nome:
            return kw.value
    return None


def e_costante(nodo, valore):
    return isinstance(nodo, ast.Constant) and nodo.value is valore


def e_vero(nodo):
    """True per True, 1, 'si'... (shell=1 conta come shell=True)."""
    return isinstance(nodo, ast.Constant) and bool(nodo.value)


def e_testo(nodo):
    return isinstance(nodo, ast.Constant) and isinstance(nodo.value, str)


def testo_costante(nodo):
    """Il testo di una stringa scritta nel codice (anche f"..." senza segnaposto), o None."""
    if e_testo(nodo):
        return nodo.value
    if isinstance(nodo, ast.JoinedStr) and all(isinstance(v, ast.Constant) for v in nodo.values):
        return "".join(v.value for v in nodo.values)
    return None


def sembra_un_segreto(nodo, nome=None):
    """Una stringa lunga almeno 6 caratteri, senza spazi né simboli da regex.

    Se il testo è uguale al nome (RESET_PASSWORD = "reset_password") non è un segreto.
    """
    testo = testo_costante(nodo)
    if testo is None:
        return False
    if nome is not None and testo.lower() == nome.lower():
        return False
    if SEGNAPOSTO.fullmatch(testo):
        return False
    return len(testo) >= 6 and not (set(testo) & CARATTERI_NON_SEGRETI)


def nome_finisce_con(nome, suffissi):
    nome = nome.lower()
    return any(nome.endswith(s) for s in suffissi)


def valore_innocuo(nodo):
    """Una costante o int(...)/float(...)/len(...): non può cambiare una query."""
    if isinstance(nodo, ast.Constant):
        return True
    return (
        isinstance(nodo, ast.Call)
        and isinstance(nodo.func, ast.Name)
        and nodo.func.id in ("int", "float", "len")
    )


def query_costruita_col_testo(arg):
    """True se la query SQL è fatta con f-string, +, % o .format."""
    if isinstance(arg, ast.JoinedStr):
        return any(
            isinstance(v, ast.FormattedValue)
            and (v.format_spec is not None or not valore_innocuo(v.value))
            for v in arg.values
        )
    if isinstance(arg, ast.BinOp):
        if isinstance(arg.op, ast.Add):
            lati = (arg.left, arg.right)
            return any(e_testo(l) for l in lati) and not all(
                isinstance(l, ast.Constant) for l in lati
            )
        if isinstance(arg.op, ast.Mod):
            return e_testo(arg.left) and not isinstance(arg.right, ast.Constant)
    if (
        isinstance(arg, ast.Call)
        and isinstance(arg.func, ast.Attribute)
        and arg.func.attr == "format"
        and e_testo(arg.func.value)
    ):
        return bool(arg.args or arg.keywords)
    return False


def usa_random(nodo, alias):
    """True se dentro al nodo c'è una chiamata a random.*"""
    for figlio in ast.walk(nodo):
        if isinstance(figlio, ast.Call):
            nome = risolvi(figlio.func, alias)
            if nome and nome.startswith("random.") and not nome.startswith("random.SystemRandom"):
                return True
    return False


def nome_bersaglio(nodo):
    """Il nome a cui si assegna: variabile, attributo o chiave tra parentesi quadre."""
    if isinstance(nodo, ast.Name):
        return nodo.id
    if isinstance(nodo, ast.Attribute):
        return nodo.attr
    if isinstance(nodo, ast.Subscript) and e_testo(nodo.slice):
        return nodo.slice.value
    return None


def coppie_da(bersaglio, valore):
    """Abbina i nomi ai valori, anche per assegnazioni come 'a, (b, c) = 1, (2, 3)'."""
    tupla = (ast.Tuple, ast.List)
    if isinstance(bersaglio, tupla) and isinstance(valore, tupla):
        if len(bersaglio.elts) == len(valore.elts):
            coppie = []
            for t, v in zip(bersaglio.elts, valore.elts):
                coppie.extend(coppie_da(t, v))
            return coppie
        return []
    nome = nome_bersaglio(bersaglio)
    return [(nome, valore)] if nome else []


def coppie_assegnazione(nodo):
    """Le coppie (nome, valore) di un'assegnazione, anche a più nomi insieme."""
    if isinstance(nodo, ast.Assign):
        bersagli, valore = nodo.targets, nodo.value
    elif isinstance(nodo, ast.AnnAssign):
        bersagli, valore = [nodo.target], nodo.value
    else:
        return []
    if valore is None:
        return []
    coppie = []
    for b in bersagli:
        coppie.extend(coppie_da(b, valore))
    return coppie


# ---------- le regole ----------


def controlla_chiamata(nodo, alias, storia):
    """Restituisce i codici delle regole che questa chiamata viola.

    Ogni elemento è un codice, oppure una coppia (codice, riga).
    """
    codici = []
    nome = risolvi(nodo.func, alias)
    metodo = nodo.func.attr if isinstance(nodo.func, ast.Attribute) else None

    if nome in ("eval", "exec"):
        codici.append("SEC001")
    if nome in ("pickle.load", "pickle.loads"):
        codici.append("SEC002")
    if nome and nome.startswith("subprocess.") and nome.split(".")[1] in FUNZIONI_SUBPROCESS:
        if e_vero(keyword(nodo, "shell")):
            codici.append("SEC003")
    if nome in COMANDI_SHELL:
        codici.append("SEC004")

    # SEC005: password="..." passata come argomento con nome
    for kw in nodo.keywords:
        if kw.arg and nome_finisce_con(kw.arg, SUFFISSI_SEGRETI) and sembra_un_segreto(kw.value, kw.arg):
            codici.append(("SEC005", kw.value.lineno))

    # SEC006: MD5 e SHA-1, a meno che siano dichiarati "non per sicurezza"
    non_per_sicurezza = e_costante(keyword(nodo, "usedforsecurity"), False)
    if not non_per_sicurezza:
        if nome in ("hashlib.md5", "hashlib.sha1"):
            codici.append("SEC006")
        elif nome == "hashlib.new":
            algoritmo = nodo.args[0] if nodo.args else keyword(nodo, "name")
            if e_testo(algoritmo) and algoritmo.value.lower() in ("md5", "sha1"):
                codici.append("SEC006")

    if nome == "yaml.unsafe_load":
        codici.append("SEC007")
    if nome == "yaml.load":
        loader = keyword(nodo, "Loader")
        if loader is None and len(nodo.args) >= 2:
            loader = nodo.args[1]
        if loader is None or "Safe" not in (risolvi(loader, alias) or ""):
            codici.append("SEC007")
    if e_costante(keyword(nodo, "verify"), False):
        codici.append("SEC008")
    if metodo in METODI_SQL and nodo.args:
        primo = nodo.args[0]
        if query_costruita_col_testo(primo) or (
            isinstance(primo, ast.Name) and query_in_variabile(primo.id, nodo, storia)
        ):
            codici.append("SEC009")
    if metodo == "run" and nome != "asyncio.run" and e_costante(keyword(nodo, "debug"), True):
        codici.append("SEC011")
    if nome == "tempfile.mktemp":
        codici.append("SEC012")
    if nome in NOMI_XML:
        codici.append("SEC013")
    valori = list(nodo.args) + [kw.value for kw in nodo.keywords]
    if any(isinstance(v, ast.Attribute) and v.attr == "MODE_ECB" for v in valori):
        codici.append("SEC014")
    if nome == "ssl._create_unverified_context":
        codici.append("SEC015")
    if metodo == "extractall" and keyword(nodo, "filter") is None:
        codici.append("SEC016")
    if metodo == "run":
        host = keyword(nodo, "host")
        if isinstance(host, ast.Constant) and host.value == "0.0.0.0":
            codici.append("SEC018")
    if metodo == "bind":
        if nodo.args and isinstance(nodo.args[0], ast.Tuple) and nodo.args[0].elts:
            primo = nodo.args[0].elts[0]
            if isinstance(primo, ast.Constant) and primo.value in ("0.0.0.0", ""):
                codici.append("SEC018")
    return codici


def _e_attributo(nodo):
    """True per app.debug = True (un attributo), non per debug = True (una variabile)."""
    bersagli = nodo.targets if isinstance(nodo, ast.Assign) else [nodo.target]
    return any(isinstance(b, ast.Attribute) for b in bersagli)


def controlla_assegnazione(nodo, alias):
    """Regole sulle assegnazioni: segreti nel codice, random per i token, ssl, DEBUG."""
    codici = []
    for nome, valore in coppie_assegnazione(nodo):
        if sembra_un_segreto(valore, nome) and nome_finisce_con(nome, SUFFISSI_SEGRETI):
            codici.append("SEC005")
        if nome_finisce_con(nome, SUFFISSI_DA_GENERARE_CASUALI) and usa_random(valore, alias):
            codici.append("SEC010")
        if nome == "verify_mode" and (nome_completo(valore) or "").endswith("CERT_NONE"):
            codici.append("SEC015")
        if nome == "_create_default_https_context" and (nome_completo(valore) or "").endswith("_create_unverified_context"):
            codici.append("SEC015")
        if nome == "check_hostname" and e_costante(valore, False):
            codici.append("SEC015")
        if nome == "debug" and e_costante(valore, True) and _e_attributo(nodo):
            codici.append("SEC011")
        if nome == "DEBUG" and e_costante(valore, True):
            codici.append("SEC019")
    return codici


def controlla_dizionario(nodo):
    """SEC005: {'password': 'abc12345'} dentro un dizionario."""
    codici = []
    for chiave, valore in zip(nodo.keys, nodo.values):
        if chiave is not None and e_testo(chiave) and sembra_un_segreto(valore, chiave.value):
            if nome_finisce_con(chiave.value, SUFFISSI_SEGRETI):
                codici.append(("SEC005", chiave.lineno))
    return codici


def controlla_except(nodo):
    """SEC017: un except che non fa niente (solo pass)."""
    if len(nodo.body) == 1 and isinstance(nodo.body[0], ast.Pass):
        return ["SEC017"]
    return []


FUNZIONI = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


def assegna_ambiti(albero):
    """Segna ogni nodo con la funzione (o il modulo) in cui si trova."""
    pila = [(albero, albero)]
    while pila:
        nodo, ambito = pila.pop()
        nodo._ambito = ambito
        nodo._modulo = albero
        nuovo = nodo if isinstance(nodo, FUNZIONI) else ambito
        for figlio in ast.iter_child_nodes(nodo):
            pila.append((figlio, nuovo))


def costruisci_storia(albero):
    """Per ogni ambito e ogni nome, cosa gli è stato assegnato, riga per riga.

    Serve a capire se cur.execute(q) usa una query SQL pericolosa (fatta col testo).
    Ogni voce è (riga, tipo, costruita) con tipo 'nuovo' (assegnazione normale,
    o parametro di funzione) oppure 'aggiungi' (q += ...).
    """
    storia = {}

    def aggiungi(ambito, nome, riga, tipo, costruita):
        storia.setdefault(id(ambito), {}).setdefault(nome, []).append((riga, tipo, costruita))

    for nodo in ast.walk(albero):
        if isinstance(nodo, FUNZIONI):
            a = nodo.args
            parametri = a.posonlyargs + a.args + a.kwonlyargs
            parametri += [x for x in (a.vararg, a.kwarg) if x is not None]
            for p in parametri:
                aggiungi(nodo, p.arg, nodo.lineno, "nuovo", False)
        elif isinstance(nodo, (ast.Assign, ast.AnnAssign)):
            for nome, valore in coppie_assegnazione(nodo):
                aggiungi(nodo._ambito, nome, nodo.lineno, "nuovo", query_costruita_col_testo(valore))
        elif isinstance(nodo, ast.AugAssign) and isinstance(nodo.target, ast.Name):
            costruita = isinstance(nodo.op, ast.Add) and query_costruita_col_testo(nodo.value)
            aggiungi(nodo._ambito, nodo.target.id, nodo.lineno, "aggiungi", costruita)

    for nomi in storia.values():
        for voci in nomi.values():
            voci.sort(key=lambda v: v[0])
    return storia


def query_in_variabile(nome, nodo, storia):
    """True se, in questo punto, la variabile contiene una query fatta col testo."""
    for ambito in (nodo._ambito, nodo._modulo):
        voci = storia.get(id(ambito), {}).get(nome)
        if not voci:
            continue
        fino_a_qui = [v for v in voci if v[0] <= nodo.lineno] or voci
        costruita = False
        for _riga, tipo, valore in fino_a_qui:
            costruita = valore if tipo == "nuovo" else (costruita or valore)
        return costruita
    return False


# ---------- il programma principale dell'analisi ----------


def analizza(codice):
    """Analizza il testo di un programma. Restituisce una lista di problemi.

    Ogni problema è un dict: codice, riga, testo_riga.
    Se il codice ha errori di sintassi lancia SyntaxError.
    """
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        albero = ast.parse(codice)
    # split("\n") e non splitlines(): così i numeri di riga sono uguali a quelli di ast.
    righe = re.split(r"\r\n|\r|\n", codice)
    assegna_ambiti(albero)
    alias = costruisci_alias(albero)
    storia = costruisci_storia(albero)
    trovati = []
    visti = set()

    for nodo in ast.walk(albero):
        if isinstance(nodo, ast.Call):
            codici = controlla_chiamata(nodo, alias, storia)
        elif isinstance(nodo, (ast.Assign, ast.AnnAssign)):
            codici = controlla_assegnazione(nodo, alias)
        elif isinstance(nodo, ast.Dict):
            codici = controlla_dizionario(nodo)
        elif isinstance(nodo, ast.ExceptHandler):
            codici = controlla_except(nodo)
        else:
            continue
        for voce in codici:
            codice_regola, numero = voce if isinstance(voce, tuple) else (voce, nodo.lineno)
            if (codice_regola, numero) in visti:
                continue
            visti.add((codice_regola, numero))
            trovati.append(
                {
                    "codice": codice_regola,
                    "riga": numero,
                    "testo_riga": righe[numero - 1].strip(),
                }
            )

    trovati.sort(key=lambda p: (p["riga"], p["codice"]))
    return trovati


def analizza_file(nome_file):
    """Legge il file (gestisce BOM e codifica dichiarata) e lo analizza.

    Può lanciare: OSError, SyntaxError, ValueError, UnicodeDecodeError, RecursionError.
    """
    with tokenize.open(nome_file) as f:
        return analizza(f.read())


# ---------- come si mostrano i risultati ----------


def rientra(codice):
    """Sposta a destra ogni riga di un pezzo di codice, per leggerlo meglio."""
    return "\n".join("      " + riga for riga in codice.splitlines())


def solo_stampabile(testo):
    """Sostituisce con ? i caratteri di controllo (per esempio quelli che muovono il cursore)."""
    return "".join(c if c.isprintable() else "?" for c in testo)


def testo_problema(problema):
    """Il testo da mostrare per un problema."""
    regola = regole()[problema["codice"]]
    righe = [
        t("Riga", "Line") + f" {problema['riga']}: {regola['titolo']} "
        f"[{problema['codice']}, {regola['cwe']}, " + t("gravità", "severity") + f" {regola['gravita']}]",
        t("  Codice: ", "  Code: ") + solo_stampabile(problema["testo_riga"]),
        t("  Perché è pericoloso: ", "  Why it is dangerous: ") + regola["cosa"],
        t("  Se intendevi:", "  If you meant:"),
    ]
    for numero, opzione in enumerate(regola["opzioni"], start=1):
        righe.append(f"    {numero}) {opzione['se']}")
    return "\n".join(righe)


def scegli_opzione(problema):
    """Fa scegliere il caso e mostra come si risolve."""
    regola = regole()[problema["codice"]]
    opzioni = regola["opzioni"]
    while True:
        try:
            risposta = input(t("  Qual è il tuo caso? Numero (Invio per andare avanti): ", "  Which is your case? Number (Enter to go on): "))
        except (EOFError, KeyboardInterrupt, RuntimeError):
            print()
            return
        if risposta == "":
            return
        if risposta.isdecimal() and 1 <= int(risposta) <= len(opzioni):
            print(t("  Come si risolve:", "  How to fix it:"), opzioni[int(risposta) - 1]["come"])
            print(t("  Sbagliato:", "  Wrong:"))
            print(rientra(regola["sbagliato"]))
            print(t("  Giusto:", "  Right:"))
            print(rientra(regola["giusto"]))
            return
        print(t(f"  Scrivi un numero da 1 a {len(opzioni)}.", f"  Type a number from 1 to {len(opzioni)}."))


def elenco_regole():
    """Il catalogo di tutte le regole, una riga ciascuna."""
    righe = []
    for codice in sorted(regole()):
        r = regole()[codice]
        righe.append(f"{codice}  {r['cwe']:<9} {r['gravita']:<6} {r['titolo']}")
    return "\n".join(righe)


def testo_regola(codice):
    """La spiegazione completa di una regola, senza bisogno di un file."""
    codice = codice.upper()
    if codice not in regole():
        return None
    r = regole()[codice]
    righe = [
        f"{codice}: {r['titolo']} [{r['cwe']}, " + t("gravità", "severity") + f" {r['gravita']}]",
        t("Perché è pericoloso: ", "Why it is dangerous: ") + r["cosa"],
        t("Sbagliato:", "Wrong:"),
        rientra(r["sbagliato"]),
        t("Giusto:", "Right:"),
        rientra(r["giusto"]),
        t("Se intendevi:", "If you meant:"),
    ]
    for numero, opzione in enumerate(r["opzioni"], start=1):
        righe.append(f"  {numero}) {opzione['se']}")
        righe.append(t(f"     Come: {opzione['come']}", f"     How: {opzione['come']}"))
    return "\n".join(righe)
