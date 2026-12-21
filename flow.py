"""Data-path view: follow user input to a dangerous use, inside one Python file.

The code is only read (with the ast module), never executed. No network.

    find_paths(source) -> list of findings      (raises SyntaxError)
    scan_file(path)    -> list of findings

A finding is a dict:
    rule, kind ("sql" | "command" | "path"), cwe, line, code (the sink line),
    confidence ("high" | "medium" | "low"),
    path: [{"line", "code", "note"}, ...]   source first, sink last.
An empty path means: the dangerous use looks risky, but no path from user input
was found. A path is never invented: every step is a real line of the file.

Rules
    SEC009  CWE-89  SQL text built with a value       (cursor.execute & co.)
    SEC003  CWE-78  shell=True in subprocess, or ["sh", "-c", text] (also with
                    sudo/env, cmd /c, powershell -Command, os.exec*/os.spawn*)
    SEC004  CWE-78  os.system, os.popen, subprocess.getoutput/getstatusoutput
    SEC020  CWE-22  file path from the user (open, os.remove, Path.read_text ...)
SEC020 is reported only when a path from user input is traced. SEC009/SEC003/
SEC004 are also reported, with an empty path and confidence "low", when the text
is built (f-string, +, %, .format, .join) from values of unknown origin.

Sources: input(), sys.argv, Flask request.args/form/values/json/data/files/
cookies/headers/view_args and request.get_json()/get_data(), Django
request.GET/POST/COOKIES/FILES/body, FastAPI route parameters (text-like type
or no type; int/float/bool and Depends(...) are not user text), Flask route
variables such as "/<name>" (not <int:...>/<float:...>/<uuid:...>).

Sanitizers: parameterised queries (the value is not in the SQL text),
int()/float()/bool()/len(), shlex.quote (command only, and only outside quotes:
"echo '" + shlex.quote(x) + "'" is not protected), an argument list without
shell=True, os.path.basename / werkzeug secure_filename / Path(...).name (path
only), realpath/abspath/normpath/resolve() followed by a containment check
(startswith with a folder that ends in a separator, e.g. base + os.sep;
is_relative_to; commonpath; or p.relative_to(base) written as its own
statement, e.g. inside try) that rejects (raise/return/abort/exit/continue/
break) or guards the use, and allow-list checks that reject: `x in ALLOWED`
(a tuple/list/set/dict, not a str), x.isdigit()/isalnum()/..., and regular
expressions that are read and found strict: re.fullmatch, or re.match/re.search
anchored with ^...$ and no flags, or a re.compile(...) pattern held by a name
assigned once. A pattern is strict when it only allows letters, digits, "_",
"-" (and "." = not for paths, " " = not for commands).

Confidence: "high" = traced path; "medium" = traced path that passes through a
container item (d["k"] = ...) or a match-case capture, or a subprocess call whose
shell= is a variable or comes from **options; "low" = no path.

Limits (known, chosen to avoid false alarms):
  * One file only. Functions are followed only when called by plain name and
    defined in the same file (module level, or nested in the calling function).
    Methods (self.f(x)), calls to lambdas and decorators are not followed (a
    lambda body is read once, with unknown parameters).
  * Calls to unknown functions return "no user data" (an imported helper is not
    assumed to pass the value through). Known text helpers (str, .strip(),
    .format, os.path.join, pathlib.Path, ...) do pass it through.
  * Module-level variables are not tracked inside functions (string/number
    constants are known to be safe; other globals are "unknown").
  * Branches are merged (tainted if tainted on any branch); loops run at most
    twice; recursion is cut (the recursive call is treated as unknown).
  * assert is not a check (python -O removes it). The folder given to
    startswith is not checked to be the right one (only that it ends in a
    separator).
  * subprocess with a list and shell=True treats every item as part of the
    command line (true on Windows; on Linux only the first item is).
  * A method held in a variable (run = cur.execute; run(q)) is not a sink.
  * shlex.quote is trusted for os.system on Windows too, where cmd.exe does not
    understand its quotes.
  * Extremely deep nesting may raise RecursionError.
"""

import ast
import re
import tokenize
import warnings
from collections import namedtuple

__all__ = ["find_paths", "scan_file"]

SQL, COMMAND, PATH = "sql", "command", "path"
ALL = frozenset((SQL, COMMAND, PATH))
SRC = "user"  # origin of real user input; other origins are ("param", name)

RULES = {
    "SEC009": (SQL, "CWE-89"),
    "SEC003": (COMMAND, "CWE-78"),
    "SEC004": (COMMAND, "CWE-78"),
    "SEC020": (PATH, "CWE-22"),
}

_MAX_CALL_DEPTH = 40

_SQL_METHODS = ("execute", "executemany", "executescript")
_SQL_KEYWORDS = ("sql", "query", "operation", "statement")
_SUBPROCESS = tuple(
    "subprocess." + n for n in ("run", "call", "check_call", "check_output", "Popen")
)
_SHELL_FUNCS = ("os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput")
_SHELL_PROGRAMS = ("sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "ash",
                   "busybox", "cmd", "powershell", "pwsh")
# Programs that start the program named after them (sudo sh -c ...).
_WRAPPERS = ("env", "sudo", "doas", "nice", "nohup", "timeout", "stdbuf", "time",
             "setsid", "busybox")
# os.exec* / os.spawn* / os.posix_spawn*: (index of the program, index of argv[0] or
# of the argument list, True if the arguments are one list).
_EXEC_FUNCS = {}
for _v in ("", "e", "p", "pe"):
    _EXEC_FUNCS["os.execl" + _v] = (0, 1, False)
    _EXEC_FUNCS["os.execv" + _v] = (0, 1, True)
    _EXEC_FUNCS["os.spawnl" + _v] = (1, 2, False)
    _EXEC_FUNCS["os.spawnv" + _v] = (1, 2, True)
_EXEC_FUNCS["os.posix_spawn"] = _EXEC_FUNCS["os.posix_spawnp"] = (0, 1, True)
del _v
_PATH_FUNCS = {
    "open": (0,), "io.open": (0,), "builtins.open": (0,), "codecs.open": (0,),
    "os.open": (0,), "os.remove": (0,), "os.unlink": (0,), "os.rmdir": (0,),
    "os.removedirs": (0,), "os.listdir": (0,), "os.scandir": (0,),
    "os.mkdir": (0,), "os.makedirs": (0,), "shutil.rmtree": (0,),
    "shutil.copy": (0, 1), "shutil.copy2": (0, 1), "shutil.copyfile": (0, 1),
    "shutil.move": (0, 1), "flask.send_file": (0,),
}
_PATH_KEYWORDS = ("file", "path", "src", "dst", "path_or_file")
_PATH_METHODS = ("open", "read_text", "read_bytes", "write_text", "write_bytes",
                 "unlink", "rmdir", "iterdir", "mkdir", "touch")

_CLEAN_FUNCS = ("int", "float", "bool", "len", "abs", "round", "complex", "ord",
                "hash", "id", "isinstance", "callable", "uuid.UUID", "decimal.Decimal")
_CLEAN_METHODS = ("isdigit", "isdecimal", "isnumeric", "isalnum", "isalpha",
                  "isidentifier", "isspace", "islower", "isupper", "istitle",
                  "isascii", "startswith", "endswith", "count", "find", "rfind",
                  "index", "rindex", "exists", "is_file", "is_dir", "is_relative_to")
_QUOTERS = ("shlex.quote", "pipes.quote")
_BASENAMES = ("os.path.basename", "posixpath.basename", "ntpath.basename")
_NORMALIZERS = tuple(
    m + "." + f for m in ("os.path", "posixpath", "ntpath")
    for f in ("realpath", "abspath", "normpath")
)
_COMMONPATH = ("os.path.commonpath", "posixpath.commonpath", "ntpath.commonpath")
_PATHLIB = tuple("pathlib." + n for n in ("Path", "PurePath", "PosixPath", "WindowsPath",
                                          "PurePosixPath", "PureWindowsPath"))
_PROPAGATORS = (
    "str", "repr", "bytes", "format", "list", "tuple", "set", "frozenset",
    "sorted", "reversed", "dict", "os.path.join", "posixpath.join", "ntpath.join",
    "urllib.parse.unquote", "urllib.parse.unquote_plus",
) + _PATHLIB
_STR_METHODS = (
    "strip", "lstrip", "rstrip", "lower", "upper", "casefold", "title",
    "capitalize", "swapcase", "replace", "format", "format_map", "join", "split",
    "rsplit", "splitlines", "partition", "rpartition", "encode", "decode",
    "removeprefix", "removesuffix", "ljust", "rjust", "center", "zfill",
    "expandtabs", "get", "getlist", "pop", "setdefault", "copy", "keys", "values",
    "items", "joinpath", "with_name", "with_suffix", "absolute", "expanduser",
    "as_posix",
)
_KEY_METHODS = ("get", "getlist", "pop", "setdefault")  # first argument is a key
_MUTATORS = ("append", "extend", "insert", "add", "update", "appendleft", "extendleft")
_VALIDATORS = ("isalnum", "isdigit", "isdecimal", "isnumeric", "isalpha", "isidentifier")
_STOPPERS = ("abort", "flask.abort", "werkzeug.exceptions.abort", "sys.exit",
             "exit", "quit", "os._exit")

_FLASK_ATTRS = ("args", "form", "values", "json", "data", "files", "cookies",
                "headers", "view_args", "query_string")
_FLASK_CALLS = ("flask.request.get_json", "flask.request.get_data")
_DJANGO_ATTRS = ("GET", "POST", "COOKIES", "FILES", "body")
_FASTAPI_VERBS = ("get", "post", "put", "delete", "patch", "options", "head",
                  "trace", "api_route", "websocket")
_VALIDATED_TYPES = ("int", "float", "bool", "UUID", "date", "datetime", "Decimal")
_FLASK_VERBS = ("route", "get", "post", "put", "delete", "patch")
_FLASK_TEXT_CONVERTERS = (None, "string", "path", "any", "default")
_TEXT_CONTAINERS = ("Optional", "List", "list", "Set", "set", "Sequence", "Union",
                    "Tuple", "tuple", "FrozenSet", "frozenset", "Iterable")

_SINK_NOTES = {
    "SEC009": "the value becomes part of the SQL text that the database runs",
    "SEC003": "shell=True: a shell reads this text as a command line",
    "SEC004": "{}() gives this text to the shell, which runs it as a command line",
    "SEC020": "{}() uses this text as a file path; '..' or a full path can reach "
              "files outside the intended folder",
}

_Flow = namedtuple("_Flow", "steps kinds approx norm")


class _Value(object):
    """What is known about a value.

    flows: origin -> _Flow (where the value may come from)
    safe:  kinds for which the value is known to be harmless (constants, int())
    built: True if it is text glued together from pieces (f-string, +, %...)
    """

    __slots__ = ("flows", "safe", "built")

    def __init__(self, flows=None, safe=frozenset(), built=False):
        self.flows = flows or {}
        self.safe = safe
        self.built = built


def _clean():
    return _Value(safe=ALL)


def _unknown():
    return _Value()


def _add_step(flow, step):
    """Append a step; steps on the same line are joined, repeats are skipped."""
    steps = flow.steps
    for old in steps:
        if old[0] == step[0] and step[2] in old[2]:
            return flow
    if steps and steps[-1][0] == step[0]:
        last = steps[-1]
        steps = steps[:-1] + ((last[0], last[1], last[2] + "; " + step[2]),)
    else:
        steps = steps + (step,)
    return flow._replace(steps=steps)


def _join_flows(old, new):
    base = max((old, new), key=lambda f: (len(f.kinds), not f.approx, -len(f.steps)))
    return base._replace(kinds=old.kinds | new.kinds, norm=old.norm and new.norm)


def _combine(values, built=None, branch=False):
    """Union of several values.

    branch=True: the same variable coming from two branches (keeps 'norm', 'built').
    branch=False: a new value computed from the parts.
    """
    flows = {}
    safe = ALL
    any_built = False
    for v in values:
        safe = safe & v.safe
        any_built = any_built or v.built
        for origin, f in v.flows.items():
            if not branch and f.norm:
                f = f._replace(norm=False)
            old = flows.get(origin)
            flows[origin] = f if old is None else _join_flows(old, f)
    if built is None:
        built = any_built if branch else False
    return _Value(flows, safe, built)


def _merge_envs(envs):
    live = [e for e in envs if e is not None]
    if not live:
        return None
    if len(live) == 1:
        return live[0]
    out = {}
    for key in set().union(*live):
        present = [e[key] for e in live if key in e]
        out[key] = present[0] if len(present) == 1 else _combine(present, branch=True)
    return out


def _dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        if base:
            return base + "." + node.attr
    return None


def _is_text(node):
    return (isinstance(node, ast.Constant) and isinstance(node.value, str)) or isinstance(
        node, ast.JoinedStr)


def _is_constant(node):
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_is_constant(e) for e in node.elts)
    if isinstance(node, ast.Dict):
        return all(k is not None and _is_constant(k) for k in node.keys) and all(
            _is_constant(v) for v in node.values)
    if isinstance(node, ast.JoinedStr):
        return all(isinstance(v, ast.Constant) for v in node.values)
    if isinstance(node, ast.BinOp):
        return _is_constant(node.left) and _is_constant(node.right)
    return False


def _quote_state(text, state):
    """Shell quoting after `text`: None (outside quotes), "'" or '"'."""
    escaped = False
    for ch in text:
        if escaped:
            escaped = False
        elif state == "'":
            if ch == "'":
                state = None
        elif ch == "\\":
            escaped = True
        elif state == '"':
            if ch == '"':
                state = None
        elif ch in "'\"":
            state = ch
    return state


def _regex_kinds(pattern, how, flags):
    """Kinds of problem that a regular expression check really excludes.

    `how` is "fullmatch", "match" or "search"; `flags` is True when flags are given.
    Only simple patterns are understood: letters, digits, "_", "-", ".", " ",
    \\d, \\w, character classes of those, groups, "|" and repeats. Anything else
    (".", \\S, [^...], inline flags, escapes) means "not a check".
    """
    if not isinstance(pattern, str):
        return frozenset()
    chars = set()
    depth = 0
    top_bar = False
    i, n = 0, len(pattern)
    starts = pattern.startswith(("^", "\\A"))
    ends = False
    while i < n:
        c = pattern[i]
        ends = False
        if c == "\\":
            if i + 1 >= n:
                return frozenset()
            e = pattern[i + 1]
            if e in "dw":
                chars.add("a")
            elif e in ".-_ ":
                chars.add(e)
            elif e == "Z":
                ends = depth == 0
            elif e not in "Ab":
                return frozenset()
            i += 2
            continue
        if c == "[":
            j = i + 1
            if j < n and pattern[j] == "^":
                return frozenset()
            members = []
            while j < n and (pattern[j] != "]" or j == i + 1):
                if pattern[j] == "\\":
                    if j + 1 >= n:
                        return frozenset()
                    e = pattern[j + 1]
                    if e in "dw":
                        members.append("a")
                    elif e in ".-_ ":
                        members.append("\\" + e)
                    else:
                        return frozenset()
                    j += 2
                    continue
                if pattern[j] == "[":  # [[:alpha:]] and nested sets
                    return frozenset()
                members.append(pattern[j])
                j += 1
            if j >= n:
                return frozenset()
            k = 0
            while k < len(members):
                m = members[k]
                if (k + 2 < len(members) and members[k + 1] == "-" and len(m) == 1
                        and len(members[k + 2]) == 1):
                    low, high = m, members[k + 2]
                    if not any(a <= low <= high <= b for a, b in (("a", "z"), ("A", "Z"), ("0", "9"))):
                        return frozenset()
                    chars.add("a")
                    k += 3
                    continue
                chars.add(m[-1] if m != "a" else "a")
                k += 1
            i = j + 1
            continue
        if c == "(":
            if pattern.startswith("(?:", i):
                i += 3
            elif pattern.startswith("(?P<", i):
                close = pattern.find(">", i)
                if close < 0 or not pattern[i + 4:close].isidentifier():
                    return frozenset()
                i = close + 1
            elif pattern.startswith("(?", i):
                return frozenset()  # inline flags, look-arounds, comments
            else:
                i += 1
            depth += 1
            continue
        if c == ")":
            depth -= 1
        elif c == "|":
            top_bar = top_bar or depth == 0
        elif c == "$":
            ends = depth == 0
        elif c == "{":
            close = pattern.find("}", i)
            if close < 0 or not re.fullmatch(r"\d*,?\d*", pattern[i + 1:close]):
                return frozenset()
            i = close + 1
            continue
        elif c in "^*+?":
            pass
        elif c.isalnum() or c in "_- ":
            chars.add(c)
        else:
            return frozenset()  # ".", quotes, "/", ";" and other symbols
        i += 1
    if how != "fullmatch":
        # match/search must be anchored at the end, without "|" outside a group
        # and without flags (re.MULTILINE makes "$" match at every line end).
        if flags or top_bar or not ends or (how == "search" and not starts):
            return frozenset()
    chars = {"a" if ch.isalnum() or ch == "_" else ch for ch in chars}
    kinds = {SQL, COMMAND, PATH}
    if "." in chars:
        kinds.discard(PATH)  # ".." is the folder above
    if " " in chars:
        kinds.discard(COMMAND)  # a space adds new arguments
    if not chars <= {"a", "-", ".", " "}:
        return frozenset()
    return frozenset(kinds)


def _defs_in(body):
    """Functions defined in these statements (not inside other functions or classes)."""
    found = {}
    stack = list(body)
    while stack:
        node = stack.pop(0)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            found[node.name] = node
            continue
        if isinstance(node, (ast.ClassDef, ast.Lambda, ast.expr)):
            continue
        stack.extend(c for c in ast.iter_child_nodes(node) if not isinstance(c, ast.expr))
    return found


def _module_constants(tree):
    """Names that only ever receive constant values (strings, numbers, tuples...)."""
    good, ok_nodes = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            if _is_constant(node.value):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    if isinstance(t, ast.Name):
                        good.add(t.id)
                        ok_nodes.add(id(t))
    bad = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            if id(node) not in ok_nodes:
                bad.add(node.id)
    return good - bad


class _Ctx(object):
    """State of the function being read."""

    def __init__(self, name, local_defs):
        self.name = name
        self.local_defs = local_defs
        self.ret = None
        self.csinks = {}
        self.jumps = []
        self.loop_depth = 0


class _Analyzer(object):
    def __init__(self, source):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            self.tree = ast.parse(source)
        self.lines = re.split(r"\r\n|\r|\n", source)
        self.alias = {}
        self.imported = set()
        modules = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    modules.add(a.name)
                    self.imported.add(a.asname or a.name.split(".")[0])
                    if a.asname:
                        self.alias[a.asname] = a.name
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                modules.add(node.module)
                for a in node.names:
                    self.imported.add(a.asname or a.name)
                    self.alias[a.asname or a.name] = node.module + "." + a.name
        self.uses_flask = any(m == "flask" or m.startswith("flask.") for m in modules)
        self.uses_fastapi = any(m == "fastapi" or m.startswith("fastapi.") for m in modules)
        self.module_defs = _defs_in(self.tree.body)
        self.consts = _module_constants(self.tree)
        # Every value given to each name anywhere in the file (None = not a plain
        # assignment: loop variable, parameter, +=, import...).
        self.assigned = {}
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    if isinstance(t, ast.Name):
                        self.assigned.setdefault(t.id, []).append(node.value)
            elif isinstance(node, ast.arg):
                self.assigned.setdefault(node.arg, []).append(None)
        stored = {}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
                stored[node.id] = stored.get(node.id, 0) + 1
        for name, count in stored.items():
            plain = len([v for v in self.assigned.get(name, ()) if v is not None])
            if count > plain:
                self.assigned.setdefault(name, []).append(None)
        self.models = self._models()
        self.input_shadowed = "input" in self.alias or any(
            (isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == "input")
            or (isinstance(n, ast.Name) and n.id == "input" and not isinstance(n.ctx, ast.Load))
            for n in ast.walk(self.tree))
        self.summaries = {}
        self._end_state = None
        self.active = []
        self.found = {}
        self.ctx = None

    # ---------- entry point ----------

    def run(self):
        self.ctx = _Ctx("<module>", self.module_defs)
        self._block(self.tree.body, {})
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._summary(node)
        out = []
        for (rule, line), flow in self.found.items():
            kind, cwe = RULES[rule]
            if flow is None:
                if kind == PATH:
                    continue
                path, confidence = [], "low"
            else:
                path = [{"line": s[0], "code": s[1], "note": s[2]} for s in flow.steps]
                confidence = "medium" if flow.approx else "high"
            out.append({
                "rule": rule, "kind": kind, "cwe": cwe, "line": line,
                "code": self.code(line), "confidence": confidence, "path": path,
            })
        out.sort(key=lambda f: (f["line"], f["rule"]))
        return out

    # ---------- helpers ----------

    def code(self, line):
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1].strip()
        return ""

    def _models(self):
        """Classes that are pydantic models (their fields come from the request)."""
        classes = [n for n in ast.walk(self.tree) if isinstance(n, ast.ClassDef)]
        models = set()
        changed = True
        while changed:
            changed = False
            for c in classes:
                if c.name in models:
                    continue
                for b in c.bases:
                    last = (_dotted(b) or "").split(".")[-1]
                    if last == "BaseModel" or last in models:
                        models.add(c.name)
                        changed = True
                        break
        return models

    def resolve(self, node, env):
        name = _dotted(node)
        if not name:
            return None
        first, _, rest = name.partition(".")
        if first in env:
            return name
        if first in self.alias:
            return self.alias[first] + ("." + rest if rest else "")
        return name

    def _source(self, node, note):
        step = (node.lineno, self.code(node.lineno), note)
        return _Value({SRC: _Flow((step,), ALL, False, False)})

    def _stepped(self, value, line, note, approx=False):
        if not value.flows:
            return value
        step = (line, self.code(line), note)
        flows = {}
        for origin, f in value.flows.items():
            f = _add_step(f, step)
            if approx and not f.approx:
                f = f._replace(approx=True)
            flows[origin] = f
        return _Value(flows, value.safe, value.built)

    def _record(self, key, flow):
        if key not in self.found:
            self.found[key] = flow
            return
        old = self.found[key]
        if flow is None:
            return
        if old is None or (old.approx, len(old.steps)) > (flow.approx, len(flow.steps)):
            self.found[key] = flow

    def _hit(self, origin, rule, line, flow):
        if origin == SRC:
            self._record((rule, line), flow)
        else:
            key = (origin[1], rule, line)
            if key not in self.ctx.csinks:
                self.ctx.csinks[key] = flow

    # ---------- functions ----------

    def _summary(self, fnode):
        if fnode in self.summaries:
            return self.summaries[fnode]
        if fnode in self.active or len(self.active) >= _MAX_CALL_DEPTH:
            return None
        self.active.append(fnode)
        saved = self.ctx
        self.ctx = _Ctx(fnode.name, _defs_in(fnode.body))
        try:
            self._block(fnode.body, self._param_env(fnode))
            summary = (self.ctx.ret or _clean(), self.ctx.csinks)
        finally:
            self.ctx = saved
            self.active.pop()
        self.summaries[fnode] = summary
        return summary

    def _param_env(self, fnode):
        a = fnode.args
        params = a.posonlyargs + a.args + a.kwonlyargs
        params += [x for x in (a.vararg, a.kwarg) if x is not None]
        routes = self._route_params(fnode)
        env = {}
        for p in params:
            if p.arg in routes and routes[p.arg] is None:
                env[p.arg] = _clean()
            elif p.arg in routes:
                step = (fnode.lineno, self.code(fnode.lineno), routes[p.arg])
                env[p.arg] = _Value({SRC: _Flow((step,), ALL, False, False)})
            else:
                env[p.arg] = _Value({("param", p.arg): _Flow((), ALL, False, False)})
        return env

    def _route_params(self, fnode):
        """Parameters that a web framework fills with data from the request."""
        found = {}
        a = fnode.args
        positional = a.posonlyargs + a.args
        defaults = dict(zip([p.arg for p in positional[len(positional) - len(a.defaults):]],
                            a.defaults))
        defaults.update({p.arg: d for p, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None})
        for dec in fnode.decorator_list:
            if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)):
                continue
            verb = dec.func.attr
            if self.uses_fastapi and verb in _FASTAPI_VERBS:
                for p in positional + a.kwonlyargs:
                    if p.arg in ("self", "cls"):
                        continue
                    default = defaults.get(p.arg)
                    if isinstance(default, ast.Call):
                        dname = (_dotted(default.func) or "").split(".")[-1]
                        if dname in ("Depends", "Security"):
                            continue
                    if self._texty(p.annotation):
                        found[p.arg] = ("FastAPI fills the parameter '%s' with data from "
                                        "the web request" % p.arg)
                    elif (_dotted(p.annotation) or "").split(".")[-1] in _VALIDATED_TYPES:
                        found[p.arg] = None  # FastAPI converts it, or rejects the request
            if self.uses_flask and verb in _FLASK_VERBS and dec.args:
                rule = dec.args[0]
                if isinstance(rule, ast.Constant) and isinstance(rule.value, str):
                    for m in re.finditer(r"<(?:(\w+)(?:\([^)>]*\))?:)?(\w+)>", rule.value):
                        if m.group(1) in _FLASK_TEXT_CONVERTERS:
                            found[m.group(2)] = ("Flask fills '%s' with part of the web "
                                                 "address (URL)" % m.group(2))
        return found

    def _texty(self, ann):
        """True if a FastAPI parameter with this type can carry free text."""
        if ann is None:
            return True
        if isinstance(ann, ast.Name):
            return ann.id in ("str", "bytes", "Any") or ann.id in self.models
        if isinstance(ann, ast.Attribute):
            return ann.attr in ("str", "Any") or ann.attr in self.models
        if isinstance(ann, ast.Constant):
            return isinstance(ann.value, str) and ann.value.replace(" ", "") in (
                "str", "Optional[str]", "str|None")
        if isinstance(ann, ast.Subscript):
            base = (_dotted(ann.value) or "").split(".")[-1]
            inner = ann.slice
            elts = inner.elts if isinstance(inner, ast.Tuple) else [inner]
            if base == "Annotated" and elts:
                return self._texty(elts[0])
            if base in _TEXT_CONTAINERS:
                return any(self._texty(e) for e in elts if not isinstance(e, ast.Constant))
            return False
        if isinstance(ann, ast.BinOp) and isinstance(ann.op, ast.BitOr):
            return any(self._texty(s) for s in (ann.left, ann.right)
                       if not isinstance(s, ast.Constant))
        return False

    def _local_function(self, func, env):
        if not isinstance(func, ast.Name) or func.id in env:
            return None
        return self.ctx.local_defs.get(func.id) or self.module_defs.get(func.id)

    def _call_local(self, fnode, node, args, kws):
        summary = self._summary(fnode)
        if summary is None:
            return _unknown()
        ret, csinks = summary
        mapping = self._map_args(fnode, node, args, kws)

        def compose(pname, inner):
            value = mapping.get(pname)
            if value is None:
                return []
            step = (node.lineno, self.code(node.lineno),
                    "passed to %s() as '%s'" % (fnode.name, pname))
            out = []
            for origin, af in value.flows.items():
                kinds = af.kinds & inner.kinds
                if kinds:
                    head = _add_step(af, step)
                    out.append((origin, _Flow(head.steps + inner.steps, kinds,
                                              af.approx or inner.approx, inner.norm)))
            return out

        for (pname, rule, line), inner in list(csinks.items()):
            kind = RULES[rule][0]
            for origin, f in compose(pname, inner):
                if kind in f.kinds:
                    self._hit(origin, rule, line, f)
        flows = {}
        for origin, inner in ret.flows.items():
            pairs = [(origin, inner)] if origin == SRC else compose(origin[1], inner)
            for o, f in pairs:
                flows[o] = f if o not in flows else _join_flows(flows[o], f)
        return _Value(flows, ret.safe, False)

    def _map_args(self, fnode, node, args, kws):
        a = fnode.args
        positional = [p.arg for p in a.posonlyargs + a.args]
        mapping, extra = {}, []
        for i, (anode, value) in enumerate(zip(node.args, args)):
            if isinstance(anode, ast.Starred):
                break
            if i < len(positional):
                mapping[positional[i]] = value
            else:
                extra.append(value)
        if extra and a.vararg is not None:
            mapping[a.vararg.arg] = _combine(extra)
        by_name = set(positional[len(a.posonlyargs):]) | {p.arg for p in a.kwonlyargs}
        rest = []
        for key, value in kws.items():
            if key in by_name:
                mapping[key] = value
            elif key is not None:
                rest.append(value)
        if rest and a.kwarg is not None:
            mapping[a.kwarg.arg] = _combine(rest)
        return mapping

    # ---------- statements ----------

    def _block(self, stmts, env):
        """Read statements in order. Returns the env after them, or None if they never finish."""
        for st in stmts:
            env = self._stmt(st, env)
            if env is None:
                return None
        return env

    def _stmt(self, node, env):
        method = getattr(self, "_st_" + type(node).__name__, None)
        if method is not None:
            return method(node, env)
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self._ev(child, env)
        return env

    def _st_FunctionDef(self, node, env):
        env.pop(node.name, None)
        return env

    _st_AsyncFunctionDef = _st_FunctionDef
    _st_ClassDef = _st_FunctionDef

    def _st_Import(self, node, env):
        for a in node.names:
            env.pop(a.asname or a.name.split(".")[0], None)
        return env

    _st_ImportFrom = _st_Import

    def _st_Pass(self, node, env):
        return env

    _st_Global = _st_Nonlocal = _st_Pass

    def _st_Assign(self, node, env):
        value = node.value
        if (len(node.targets) == 1 and isinstance(node.targets[0], (ast.Tuple, ast.List))
                and isinstance(value, (ast.Tuple, ast.List))
                and len(node.targets[0].elts) == len(value.elts)
                and not any(isinstance(e, ast.Starred) for e in node.targets[0].elts + value.elts)):
            values = [self._ev(v, env) for v in value.elts]
            for t, v in zip(node.targets[0].elts, values):
                self._bind(t, v, env, node.lineno)
            return env
        v = self._ev(value, env)
        for t in node.targets:
            self._bind(t, v, env, node.lineno)
        return env

    def _st_AnnAssign(self, node, env):
        if node.value is not None:
            self._bind(node.target, self._ev(node.value, env), env, node.lineno)
        return env

    def _st_AugAssign(self, node, env):
        current = self._ev(node.target, env)
        value = self._ev(node.value, env)
        result = self._binop(node.op, current, value, node.target, node.value)
        self._bind(node.target, result, env, node.lineno, "added to '%s'")
        return env

    def _bind(self, target, value, env, line, note="stored in '%s'", approx=False):
        if isinstance(target, ast.Name):
            env[target.id] = self._stepped(value, line, note % target.id, approx)
            prefix = target.id + "."
            for key in [k for k in env if k.startswith(prefix)]:
                del env[key]
        elif isinstance(target, ast.Starred):
            self._bind(target.value, value, env, line, note, approx)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for e in target.elts:
                self._bind(e, value, env, line, note, approx)
        elif isinstance(target, ast.Attribute):
            key = _dotted(target)
            if key:
                env[key] = self._stepped(value, line, note % key, approx)
            else:
                self._ev(target.value, env)
        elif isinstance(target, ast.Subscript):
            self._ev(target.slice, env)
            key = _dotted(target.value)
            if key:
                old = env.get(key)
                if old is None:
                    old = self._ev(target.value, env)
                new = self._stepped(value, line, note % key, True)
                env[key] = _combine([old, new], branch=True)

    def _st_Expr(self, node, env):
        self._ev(node.value, env)
        call = node.value
        if isinstance(call, ast.Call):
            if self.resolve(call.func, env) in _STOPPERS:
                return None
            # p.relative_to(base) raises ValueError when p is outside base.
            if isinstance(call.func, ast.Attribute) and call.func.attr == "relative_to" and call.args:
                fact = self._contained(call.func.value, env)
                if fact:
                    return self._apply(env, [fact])
        return env

    def _st_Return(self, node, env):
        value = self._ev(node.value, env) if node.value is not None else _clean()
        value = self._stepped(value, node.lineno, "returned by %s()" % self.ctx.name)
        ctx = self.ctx
        ctx.ret = value if ctx.ret is None else _combine([ctx.ret, value], branch=True)
        return None

    def _st_Raise(self, node, env):
        for child in (node.exc, node.cause):
            if child is not None:
                self._ev(child, env)
        return None

    def _st_Break(self, node, env):
        if self.ctx.jumps:
            self.ctx.jumps[-1].append(dict(env))
        return None

    _st_Continue = _st_Break

    def _st_Delete(self, node, env):
        for t in node.targets:
            if isinstance(t, ast.Name):
                env.pop(t.id, None)
            else:
                self._ev(t, env)
        return env

    def _st_Assert(self, node, env):
        self._ev(node.test, env)
        return env

    def _st_If(self, node, env):
        self._ev(node.test, env)
        true_facts, false_facts = self._facts(node.test, env)
        a = self._block(node.body, self._apply(env, true_facts))
        b = self._block(node.orelse, self._apply(env, false_facts))
        return _merge_envs([a, b])

    def _loop(self, node, env, prepare):
        ctx = self.ctx
        passes = 2 if ctx.loop_depth < 2 else 1
        ctx.loop_depth += 1
        current = env
        jumps_all = []
        try:
            for _ in range(passes):
                body_env = dict(current)
                prepare(body_env)
                ctx.jumps.append([])
                end = self._block(node.body, body_env)
                jumps = ctx.jumps.pop()
                jumps_all.extend(jumps)
                current = _merge_envs([current, end] + jumps)
        finally:
            ctx.loop_depth -= 1
        after = self._block(node.orelse, dict(current)) if node.orelse else current
        return _merge_envs([after] + jumps_all)

    def _st_For(self, node, env):
        items = self._ev(node.iter, env)

        def prepare(e):
            self._bind(node.target, items, e, node.lineno, "each item is put into '%s'")

        return self._loop(node, env, prepare)

    _st_AsyncFor = _st_For

    def _st_While(self, node, env):
        self._ev(node.test, env)
        return self._loop(node, env, lambda e: self._ev(node.test, e))

    def _st_With(self, node, env):
        for item in node.items:
            value = self._ev(item.context_expr, env)
            if item.optional_vars is not None:
                self._bind(item.optional_vars, value, env, node.lineno)
        return self._block(node.body, env)

    _st_AsyncWith = _st_With

    def _st_Try(self, node, env):
        start = dict(env)
        body = self._block(node.body, dict(env))
        handler_start = _merge_envs([start, body])
        outs = []
        if body is not None:
            outs.append(self._block(node.orelse, body) if node.orelse else body)
        for h in node.handlers:
            henv = dict(handler_start)
            if h.type is not None:
                self._ev(h.type, henv)
            if h.name:
                henv[h.name] = _unknown()
            outs.append(self._block(h.body, henv))
        result = _merge_envs(outs)
        if node.finalbody:
            final = self._block(node.finalbody, dict(result if result is not None else handler_start))
            if result is None or final is None:
                return None
            return final
        return result

    _st_TryStar = _st_Try

    def _st_Match(self, node, env):
        subject = self._ev(node.subject, env)
        outs = [env]
        for case in node.cases:
            cenv = dict(env)
            for p in ast.walk(case.pattern):
                for attr in ("name", "rest"):
                    name = getattr(p, attr, None)
                    if isinstance(name, str):
                        cenv[name] = self._stepped(subject, case.pattern.lineno,
                                                   "matched into '%s'" % name, True)
                if isinstance(p, ast.expr):
                    self._ev(p, cenv)
            if case.guard is not None:
                self._ev(case.guard, cenv)
            outs.append(self._block(case.body, cenv))
        return _merge_envs(outs)

    # ---------- checks that make a value safe ----------

    def _facts(self, test, env):
        """(facts if the test is true, facts if it is false); a fact is (name, effect)."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            t, f = self._facts(test.operand, env)
            return f, t
        if isinstance(test, ast.BoolOp):
            parts = [self._facts(v, env) for v in test.values]
            if isinstance(test.op, ast.And):
                return [x for p in parts for x in p[0]], []
            return [], [x for p in parts for x in p[1]]
        if isinstance(test, ast.Call):
            fact = self._call_fact(test, env)
            return ([fact], []) if fact else ([], [])
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            op, left, right = test.ops[0], test.left, test.comparators[0]
            if isinstance(op, (ast.In, ast.NotIn)) and isinstance(left, ast.Name):
                if self._allow_list(right, env):
                    fact = (left.id, "valid")
                    return ([fact], []) if isinstance(op, ast.In) else ([], [fact])
            if isinstance(op, (ast.Eq, ast.NotEq)):
                for side in (left, right):
                    fact = self._commonpath_fact(side, env)
                    if fact:
                        return ([fact], []) if isinstance(op, ast.Eq) else ([], [fact])
        return [], []

    def _allow_list(self, node, env):
        # `x in "some text"` only checks that x is a piece of the text ("" or "/").
        if isinstance(node, (ast.Constant, ast.JoinedStr)):
            return isinstance(node, ast.Constant) and not isinstance(
                node.value, (str, bytes)) and _is_constant(node)
        if _is_constant(node):
            return True
        if isinstance(node, ast.Name):
            if any(isinstance(v, ast.JoinedStr) or (isinstance(v, ast.Constant)
                                                    and isinstance(v.value, (str, bytes)))
                   for v in self.assigned.get(node.id, ())):
                return False
            value = env.get(node.id)
            if value is None:
                return node.id in self.consts
            return not value.flows and value.safe == ALL
        return False

    def _call_fact(self, call, env):
        func = call.func
        name = self.resolve(func, env)
        if name in ("re.fullmatch", "re.match", "re.search"):
            if len(call.args) >= 2 and isinstance(call.args[1], ast.Name):
                flags = call.args[2:] + [k.value for k in call.keywords if k.arg == "flags"]
                kinds = _regex_kinds(self._text_value(call.args[0]), name[3:], bool(flags))
                if kinds:
                    return (call.args[1].id, kinds)
            return None
        if isinstance(func, ast.Attribute):
            if func.attr == "startswith" and call.args:
                if not self._ends_with_separator(call.args[0]):
                    return None  # "/srv/files2" starts with "/srv/files"
                return self._contained(func.value, env)
            if func.attr == "is_relative_to" and call.args:
                return self._contained(func.value, env)
            if func.attr in _VALIDATORS and not call.args and isinstance(func.value, ast.Name):
                return (func.value.id, "valid")
            if (func.attr in ("fullmatch", "match", "search") and len(call.args) == 1
                    and isinstance(call.args[0], ast.Name)):
                kinds = _regex_kinds(self._compiled_pattern(func.value), func.attr, False)
                if kinds:
                    return (call.args[0].id, kinds)
        return None

    def _text_value(self, node):
        """The str of a constant, or of a name that only ever holds that constant."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name):
            values = self.assigned.get(node.id, ())
            if len(values) == 1 and node.id not in self.imported:
                return self._text_value(values[0]) if isinstance(values[0], ast.Constant) else None
        return None

    def _compiled_pattern(self, node):
        """The pattern text of re.compile("...") or of a name that only holds it."""
        if isinstance(node, ast.Name):
            values = self.assigned.get(node.id, ())
            if len(values) != 1 or node.id in self.imported:
                return None
            node = values[0]
        if (isinstance(node, ast.Call) and node.args
                and self.resolve(node.func, {}) == "re.compile"):
            flags = node.args[1:] + [k.value for k in node.keywords if k.arg == "flags"]
            if flags:
                return None
            return self._text_value(node.args[0])
        return None

    def _ends_with_separator(self, node, seen=()):
        """True if the text certainly ends with a folder separator ("/", "\\\\", os.sep)."""
        if isinstance(node, ast.Constant):
            return isinstance(node.value, str) and node.value.endswith(("/", "\\"))
        if isinstance(node, ast.Tuple):
            return bool(node.elts) and all(self._ends_with_separator(e, seen) for e in node.elts)
        if isinstance(node, ast.JoinedStr):
            return bool(node.values) and self._ends_with_separator(node.values[-1], seen)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self._ends_with_separator(node.right, seen)
        if isinstance(node, ast.Attribute):
            return self.resolve(node, {}) in ("os.sep", "os.path.sep", "posixpath.sep",
                                              "ntpath.sep")
        if isinstance(node, ast.Call) and self.resolve(node.func, {}) in (
                "os.path.join", "posixpath.join", "ntpath.join"):
            last = node.args[-1] if node.args else None
            return isinstance(last, ast.Constant) and last.value == "" and len(node.args) > 1
        if isinstance(node, ast.Name) and node.id not in seen:
            values = self.assigned.get(node.id, ())
            return bool(values) and all(self._ends_with_separator(v, seen + (node.id,))
                                        for v in values)
        return False

    def _contained(self, expr, env):
        """The variable checked by a containment test, if the test really protects it."""
        if isinstance(expr, ast.Name):
            value = env.get(expr.id)
            if value is not None and value.flows and all(f.norm for f in value.flows.values()):
                return (expr.id, "contained")
            return None
        if isinstance(expr, ast.Call):
            func = expr.func
            if self.resolve(func, env) in _NORMALIZERS and expr.args and isinstance(expr.args[0], ast.Name):
                return (expr.args[0].id, "forced")
            if (isinstance(func, ast.Attribute) and func.attr == "resolve"
                    and isinstance(func.value, ast.Name)):
                return (func.value.id, "forced")
        return None

    def _commonpath_fact(self, side, env):
        if isinstance(side, ast.Call) and self.resolve(side.func, env) in _COMMONPATH and side.args:
            items = side.args[0]
            if isinstance(items, (ast.List, ast.Tuple)):
                for e in items.elts:
                    fact = self._contained(e, env)
                    if fact:
                        return fact
        return None

    def _apply(self, env, facts):
        env = dict(env)
        for name, effect in facts:
            value = env.get(name)
            if value is None or not value.flows:
                continue
            if effect == "valid" or effect == ALL:
                env[name] = _clean()
                continue
            if isinstance(effect, frozenset):  # a check that excludes only some kinds
                for kind in effect:
                    value = self._sanitize(value, kind)
                env[name] = value
                continue
            flows = {}
            for origin, f in value.flows.items():
                if effect == "forced" or f.norm:
                    kinds = f.kinds - {PATH}
                    if kinds:
                        flows[origin] = f._replace(kinds=kinds)
                else:
                    flows[origin] = f
            env[name] = _Value(flows, value.safe | {PATH}, value.built)
        return env

    # ---------- expressions ----------

    def _ev(self, node, env):
        method = getattr(self, "_ev_" + type(node).__name__, None)
        if method is not None:
            return method(node, env)
        values = [self._ev(c, env) for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr)]
        return _combine(values) if values else _unknown()

    def _ev_Constant(self, node, env):
        return _clean()

    def _ev_Name(self, node, env):
        value = env.get(node.id)
        if value is not None:
            return value
        if self.resolve(node, env) == "sys.argv":
            return self._source(node, "sys.argv holds the words typed after the program "
                                      "name on the command line")
        if node.id in self.consts or node.id in self.imported or node.id in self.module_defs:
            return _clean()
        return _unknown()

    def _ev_Attribute(self, node, env):
        key = _dotted(node)
        if key and key in env:
            return env[key]
        if self.resolve(node, env) == "sys.argv":
            return self._source(node, "sys.argv holds the words typed after the program "
                                      "name on the command line")
        base_name = self.resolve(node.value, env)
        if base_name == "flask.request" and node.attr in _FLASK_ATTRS:
            return self._source(node, "request.%s holds data sent by the web browser "
                                      "(Flask)" % node.attr)
        if (node.attr in _DJANGO_ATTRS and base_name and base_name != "flask.request"
                and base_name.split(".")[-1] == "request"):
            return self._source(node, "request.%s holds data sent by the web browser "
                                      "(Django)" % node.attr)
        value = self._ev(node.value, env)
        if node.attr in ("name", "stem") and self._is_pathlike(node.value, env):
            return self._sanitize(value, PATH)
        return _combine([value])

    def _is_pathlike(self, node, env):
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return True
        return isinstance(node, ast.Call) and self.resolve(node.func, env) in _PATHLIB

    def _ev_Subscript(self, node, env):
        value = self._ev(node.value, env)
        self._ev(node.slice, env)
        return _combine([value])

    def _ev_JoinedStr(self, node, env, state=None):
        values = []
        for v in node.values:
            value = self._ev(v, env)
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                state = _quote_state(v.value, state)
            elif isinstance(v, ast.FormattedValue):
                value = self._quoted_hole(v.value, env, state, value)
            values.append(value)
        has_holes = any(isinstance(v, ast.FormattedValue) for v in node.values)
        self._end_state = state
        return _combine(values, built=has_holes)

    def _quoted_hole(self, expr, env, state, value):
        """shlex.quote(x) placed inside '...' or "..." no longer protects x."""
        if state is None or not isinstance(expr, ast.Call) or not expr.args:
            return value
        if self.resolve(expr.func, env) not in _QUOTERS:
            return value
        raw = self._stepped(self._ev(expr.args[0], env), expr.lineno,
                            "shlex.quote() does not protect text that is put inside quotes")
        return _combine([value, raw])

    def _ev_FormattedValue(self, node, env):
        value = self._ev(node.value, env)
        if node.format_spec is not None:
            self._ev(node.format_spec, env)
        return value

    def _ev_BinOp(self, node, env):
        chain = []
        left = node
        while isinstance(left, ast.BinOp):  # long a + b + c + ... chains without deep recursion
            chain.append(left)
            left = left.left
        acc, state = self._ev_text_part(left, env, None)
        acc_node = left
        for b in reversed(chain):
            if isinstance(b.op, ast.Add):
                right, state = self._ev_text_part(b.right, env, state)
            else:
                right, state = self._ev(b.right, env), None
            acc = self._binop(b.op, acc, right, acc_node, b.right)
            acc_node = b
        return acc

    def _ev_text_part(self, node, env, state):
        """Value of one piece of "a" + b + "c", and the shell quote state after it."""
        if isinstance(node, ast.JoinedStr):
            value = self._ev_JoinedStr(node, env, state)
            return value, self._end_state
        value = self._ev(node, env)
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return value, _quote_state(node.value, state)
        return self._quoted_hole(node, env, state, value), state

    def _binop(self, op, left, right, left_node, right_node):
        if isinstance(op, (ast.Add, ast.Mod)):
            built = left.built or right.built or _is_text(left_node) or _is_text(right_node)
            return _combine([left, right], built=built)
        return _combine([left, right])

    def _ev_BoolOp(self, node, env):
        return _combine([self._ev(v, env) for v in node.values], branch=True)

    def _ev_UnaryOp(self, node, env):
        value = self._ev(node.operand, env)
        if isinstance(node.op, ast.Not):
            return _clean()
        return _combine([value])

    def _ev_Compare(self, node, env):
        self._ev(node.left, env)
        for c in node.comparators:
            self._ev(c, env)
        return _clean()

    def _ev_IfExp(self, node, env):
        self._ev(node.test, env)
        return _combine([self._ev(node.body, env), self._ev(node.orelse, env)], branch=True)

    def _ev_List(self, node, env):
        return _combine([self._ev(e, env) for e in node.elts])

    _ev_Tuple = _ev_Set = _ev_List

    def _ev_Dict(self, node, env):
        parts = [self._ev(k, env) for k in node.keys if k is not None]
        parts += [self._ev(v, env) for v in node.values]
        return _combine(parts)

    def _comprehension(self, node, env, results):
        cenv = dict(env)
        for gen in node.generators:
            items = self._ev(gen.iter, cenv)
            self._bind(gen.target, items, cenv, node.lineno, "each item is put into '%s'")
            for cond in gen.ifs:
                self._ev(cond, cenv)
        return _combine([self._ev(r, cenv) for r in results(node)])

    def _ev_ListComp(self, node, env):
        return self._comprehension(node, env, lambda n: [n.elt])

    _ev_SetComp = _ev_GeneratorExp = _ev_ListComp

    def _ev_DictComp(self, node, env):
        return self._comprehension(node, env, lambda n: [n.key, n.value])

    def _ev_Lambda(self, node, env):
        # The body is read once, so that a dangerous use of a value from the
        # enclosing code is seen. Its parameters are unknown values.
        lenv = dict(env)
        a = node.args
        for p in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]:
            lenv[p.arg] = _unknown()
        self._ev(node.body, lenv)
        return _unknown()

    def _ev_NamedExpr(self, node, env):
        value = self._ev(node.value, env)
        self._bind(node.target, value, env, node.lineno)
        return value

    def _ev_Starred(self, node, env):
        return self._ev(node.value, env)

    def _ev_Await(self, node, env):
        return self._ev(node.value, env)

    def _ev_Yield(self, node, env):
        if node.value is not None:
            self._ev(node.value, env)
        return _unknown()

    _ev_YieldFrom = _ev_Yield

    def _ev_Slice(self, node, env):
        for part in (node.lower, node.upper, node.step):
            if part is not None:
                self._ev(part, env)
        return _clean()

    def _sanitize(self, value, kind):
        flows = {}
        for origin, f in value.flows.items():
            kinds = f.kinds - {kind}
            if kinds:
                flows[origin] = f._replace(kinds=kinds, norm=False)
        return _Value(flows, value.safe | {kind}, False)

    @staticmethod
    def _normalize(value):
        flows = {o: f._replace(norm=True) for o, f in value.flows.items()}
        return _Value(flows, value.safe, False)

    def _ev_Call(self, node, env):
        func = node.func
        name = self.resolve(func, env)
        method = func.attr if isinstance(func, ast.Attribute) else None
        receiver = self._ev(func.value, env) if method else None
        args = [self._ev(a, env) for a in node.args]
        kws = {}
        for k in node.keywords:
            value = self._ev(k.value, env)
            kws[k.arg] = value if k.arg not in kws else _combine([kws[k.arg], value])

        if name in ("input", "builtins.input") and not self.input_shadowed:
            return self._source(node, "input() reads the text typed by the user")
        if name in _FLASK_CALLS:
            return self._source(node, "request.%s() returns data sent by the web browser "
                                      "(Flask)" % method)
        self._check_sinks(node, name, method, args, kws, receiver, env)

        local = self._local_function(func, env)
        if local is not None:
            return self._call_local(local, node, args, kws)

        everything = args + list(kws.values())
        if method in _MUTATORS and everything:
            key = _dotted(func.value)
            if key:
                added = self._stepped(_combine(everything), node.lineno, "added to '%s'" % key)
                env[key] = _combine([receiver, added], branch=True)
            return _clean()
        if name in _CLEAN_FUNCS or method in _CLEAN_METHODS:
            return _clean()
        first = args[0] if args else _unknown()
        if name in _QUOTERS:
            return self._sanitize(first, COMMAND)
        if name in _BASENAMES or (name or "").endswith("secure_filename"):
            return self._sanitize(first, PATH)
        if name in _NORMALIZERS:
            return self._normalize(first)
        if method == "resolve" and receiver is not None:
            return self._normalize(receiver)
        if name in _PROPAGATORS:
            return _combine(everything) if everything else _clean()
        if method in _STR_METHODS and receiver is not None:
            if method in _KEY_METHODS:
                parts = [receiver] + args[1:] + list(kws.values())
            else:
                parts = [receiver] + everything
            built = method in ("format", "format_map", "join") and _is_text(func.value)
            return _combine(parts, built=built)
        return _unknown()

    # ---------- dangerous uses ----------

    def _keyword_node(self, node, names):
        for k in node.keywords:
            if k.arg in names:
                return k
        return None

    def _first_value(self, args, kws, names):
        if args:
            return args[0]
        for n in names:
            if n in kws:
                return kws[n]
        return None

    def _check_sinks(self, node, name, method, args, kws, receiver, env):
        if method in _SQL_METHODS:
            query = self._first_value(args, kws, _SQL_KEYWORDS)
            if query is not None:
                self._sink("SEC009", node, query, _SINK_NOTES["SEC009"])
        if name in _SUBPROCESS:
            # shell=<a variable or expression>, or **options that may hold shell=True:
            # treated as a shell, with confidence "medium".
            shell_kw = self._keyword_node(node, ("shell",))
            shown = None
            if shell_kw is not None:
                shell = not (isinstance(shell_kw.value, ast.Constant) and not shell_kw.value.value)
                if shell and not isinstance(shell_kw.value, ast.Constant):
                    shown = "shell=" + ast.unparse(shell_kw.value)[:40]
            else:
                spread = [k.value for k in node.keywords
                          if k.arg is None and self._may_hold_shell(k.value)]
                shell = bool(spread)
                if shell:
                    shown = "**" + ast.unparse(spread[0])[:40]
            maybe = shown is not None
            cmd_node = node.args[0] if node.args else None
            if cmd_node is None:
                kw = self._keyword_node(node, ("args",))
                cmd_node = kw.value if kw is not None else None
            if cmd_node is not None:
                if shell:
                    # A list with shell=True: on Windows every item is joined into
                    # the command line; on Linux and macOS the first one is.
                    value = self._first_value(args, kws, ("args",))
                    note = _SINK_NOTES["SEC003"]
                    if maybe:
                        note = ("%s may set shell=True: then a shell reads this text as a "
                                "command line" % shown)
                    self._sink("SEC003", node, value, note, approx=maybe)
                elif isinstance(cmd_node, (ast.List, ast.Tuple)):
                    found = self._shell_list(cmd_node.elts, env)
                    if found is not None:
                        self._sink("SEC003", node, found[1],
                                   "the shell '%s' runs this text as a command line" % found[0])
        if name in _EXEC_FUNCS:
            program, first, is_list = _EXEC_FUNCS[name]
            if is_list:
                argv = node.args[first] if len(node.args) > first else None
                items = argv.elts if isinstance(argv, (ast.List, ast.Tuple)) else None
            else:
                items = node.args[first:]
            if items is not None and len(node.args) > program:
                found = self._shell_list([node.args[program]] + list(items[1:]), env)
                if found is not None:
                    self._sink("SEC003", node, found[1],
                               "%s() starts the shell '%s', which runs this text as a "
                               "command line" % (name, found[0]))
        if name in _SHELL_FUNCS:
            value = self._first_value(args, kws, ("cmd", "command"))
            if value is not None:
                self._sink("SEC004", node, value, _SINK_NOTES["SEC004"].format(name))
        if name in _PATH_FUNCS:
            for index in _PATH_FUNCS[name]:
                if index < len(args):
                    value = args[index]
                elif index == 0:
                    value = self._first_value([], kws, _PATH_KEYWORDS)
                else:
                    value = None
                if value is not None:
                    self._sink("SEC020", node, value, _SINK_NOTES["SEC020"].format(name))
        elif method in _PATH_METHODS and receiver is not None:
            self._sink("SEC020", node, receiver, _SINK_NOTES["SEC020"].format("." + method))

    def _may_hold_shell(self, node, seen=()):
        """Can **node give shell= a true value? Unknown dictionaries can."""
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if key is None:  # {**other}
                    if self._may_hold_shell(value, seen):
                        return True
                elif not isinstance(key, ast.Constant):
                    return True
                elif key.value == "shell":
                    return not (isinstance(value, ast.Constant) and not value.value)
            return False
        if (isinstance(node, ast.Call) and self.resolve(node.func, {}) == "dict"
                and not node.args):
            for k in node.keywords:
                if k.arg is None:
                    if self._may_hold_shell(k.value, seen):
                        return True
                elif k.arg == "shell":
                    return not (isinstance(k.value, ast.Constant) and not k.value.value)
            return False
        if isinstance(node, ast.Name) and node.id not in seen:
            values = self.assigned.get(node.id, ())
            if not values or any(v is None for v in values):
                return True
            return any(self._may_hold_shell(v, seen + (node.id,)) for v in values)
        return True

    def _shell_list(self, elts, env):
        """["sh", "-c", text]: the text after the flag is a command line.

        Returns (shell name, value of the items after the flag), or None.
        """
        def word(e):
            if isinstance(e, ast.Constant) and isinstance(e.value, str):
                return e.value
            return None

        start = 0
        while start < len(elts):
            text = word(elts[start])
            if text is None:
                return None
            program = re.split(r"[\\/]", text)[-1].lower()
            if program.endswith(".exe"):
                program = program[:-4]
            if program in _SHELL_PROGRAMS and program != "busybox":
                break
            if program not in _WRAPPERS:
                return None
            # Skip the options and values of the wrapper (sudo -u x sh -c ...).
            start += 1
            while start < len(elts) and word(elts[start]) is not None and not (
                    re.split(r"[\\/]", word(elts[start]))[-1].lower().replace(".exe", "")
                    in _SHELL_PROGRAMS + _WRAPPERS):
                start += 1
        else:
            return None
        for i in range(start + 1, len(elts)):
            flag = word(elts[i])
            if flag is None:
                return None
            if self._is_command_flag(program, flag):
                rest = [self._ev(x, env) for x in elts[i + 1:]]
                return (program, _combine(rest)) if rest else None
        return None

    @staticmethod
    def _is_command_flag(program, flag):
        """True if the option tells the shell to run the next argument as a command line."""
        lower = flag.lower()
        if program == "cmd":
            return lower in ("/c", "/k", "/r")
        if program in ("powershell", "pwsh"):
            # PowerShell accepts any unambiguous start of -Command / -EncodedCommand.
            name = lower.lstrip("-/")
            return lower[:1] in ("-", "/") and bool(name) and (
                "command".startswith(name) or "encodedcommand".startswith(name)
                or name in ("ec", "e", "enc"))
        # sh -c, bash -lc, sh -ec ...: options may be grouped after one "-".
        return re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", flag) is not None

    def _sink(self, rule, node, value, note, approx=False):
        kind = RULES[rule][0]
        line = node.lineno
        step = (line, self.code(line), note)
        for origin, f in value.flows.items():
            if kind in f.kinds:
                if approx:
                    f = f._replace(approx=True)
                self._hit(origin, rule, line, f._replace(steps=f.steps + (step,)))
        if kind != PATH and value.built and kind not in value.safe:
            self._record((rule, line), None)


def find_paths(source):
    """Find SQL injection, command injection and path traversal, with their data paths.

    Raises SyntaxError if the source is not valid Python. Never runs the code.
    """
    return _Analyzer(source).run()


def scan_file(path):
    """Read a file (BOM and declared encoding are respected) and call find_paths."""
    with tokenize.open(path) as f:
        return find_paths(f.read())
