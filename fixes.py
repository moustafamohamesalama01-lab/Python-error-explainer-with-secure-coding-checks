"""Suggest a safe rewrite for a finding, only when behaviour is certainly kept.

The source is only read with the ast module: it is never executed and no file
is written. "No fix" (None) is always the answer in case of doubt.

Path traversal (SEC020) has no automatic fix: every possible change (for
example keeping only the file name) can reject paths the program accepts today.
"""

import ast
import re
import warnings

import flow

# Database modules whose placeholder style is known.
PLACEHOLDERS = {
    "sqlite3": "?",
    "psycopg2": "%s",
    "psycopg": "%s",
    "pymysql": "%s",
    "MySQLdb": "%s",
    "mysql.connector": "%s",
}
# Real executables (not shell built-ins) whose arguments are host names, which
# never need the shell to expand "*" or "~" or to keep spaces together.
PROGRAMS = ("ping", "nslookup", "tracert", "traceroute")
SUBPROCESS_CALLS = tuple("subprocess." + n for n in ("run", "call", "check_call", "check_output"))
SAFE_KEYWORDS = ("check", "capture_output", "text", "timeout", "stdout", "stderr",
                 "encoding", "universal_newlines", "cwd")
STR_METHODS = ("strip", "lstrip", "rstrip", "lower", "upper")
FASTAPI_VERBS = ("get", "post", "put", "delete", "patch", "options", "head", "api_route")
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
MARK = "\x00"

SQL_EXPLANATION = (
    "The value is now sent with a parameterised query. A query is the command sent "
    "to the database. A placeholder ({mark}) is a mark in the query that stands for "
    "a value; the database driver (the library that talks to the database) receives "
    "the value separately, so the text typed by a user cannot change the command."
)
COMMAND_EXPLANATION = (
    "The command is now a list of arguments (one item for each word) run without a "
    "shell. A shell is the program that reads terminal commands and treats symbols "
    "such as ; as new commands. Without it, the text typed by a user stays a single "
    "argument (a value given to the program)."
)


def _dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return base + "." + node.attr if base else None
    return None


class _Module:
    """What can be known about names by reading the program."""

    def __init__(self, tree):
        self.tree = tree
        self.parents = {}
        self.imports = {}
        self.globals = set()
        self.bindings = {}  # name -> [(scope, value or None, parameter or None)]
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                self.parents[child] = parent
        for node in ast.walk(tree):
            self._visit(node)

    def scope(self, node):
        while node in self.parents:
            node = self.parents[node]
            if isinstance(node, FUNCTIONS + (ast.Lambda, ast.ClassDef)):
                return node
        return self.tree

    def _bind(self, name, node, value=None, param=None):
        self.bindings.setdefault(name, []).append((self.scope(node), value, param))

    def _visit(self, node):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                if isinstance(node, ast.ImportFrom):
                    name, real = a.asname or a.name, "%s.%s" % (node.module, a.name)
                elif a.asname:
                    name, real = a.asname, a.name
                else:
                    name = real = a.name.split(".")[0]
                self.imports.setdefault(name, set()).add(real)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            self.globals.update(node.names)
        elif isinstance(node, FUNCTIONS + (ast.ClassDef,)):
            self._bind(node.name, node)
        elif isinstance(node, ast.arg):
            owner = self.parents[self.parents[node]]  # arg -> arguments -> function
            self.bindings.setdefault(node.arg, []).append((owner, None, node))
        elif isinstance(node, ast.ExceptHandler) and node.name:
            self._bind(node.name, node)
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            parent = self.parents[node]
            value = None
            if isinstance(parent, ast.Assign) and node in parent.targets:
                value = parent.value
            elif isinstance(parent, ast.AnnAssign):
                value = parent.value
            elif isinstance(parent, ast.withitem):
                value = parent.context_expr
            self._bind(node.id, node, value)

    def resolve(self, node):
        """Real dotted name of an expression, or None when a name is rebound."""
        name = _dotted(node)
        if not name:
            return None
        first, _, rest = name.partition(".")
        if first in self.bindings:
            return None
        real = self.imports.get(first)
        if real is None:
            return name
        if len(real) != 1:
            return None
        return next(iter(real)) + ("." + rest if rest else "")

    def lookup(self, name, at):
        """The bindings that give `name` its value at node `at`."""
        if name in self.globals or name in self.imports:
            return []
        local = self.scope(at)
        for scope in (local, self.tree):
            found = [b for b in self.bindings.get(name, []) if b[0] is scope]
            if found:
                return found
        return []

    def is_text(self, node, at, seen=()):
        """True only if the expression is certainly a str for normal input."""
        if isinstance(node, ast.Constant):
            return isinstance(node.value, str)
        if isinstance(node, ast.JoinedStr):
            return True
        if isinstance(node, ast.Name):
            found = self.lookup(node.id, at)
            if node.id in seen or not found:
                return False
            for scope, value, param in found:
                if param is not None:
                    if not self._fastapi_text(scope, param):
                        return False
                elif value is None or not self.is_text(value, at, seen + (node.id,)):
                    return False
            return True
        if isinstance(node, ast.Subscript):
            if self.resolve(node.value) == "sys.argv":
                index = node.slice
                index = getattr(index, "value", index) if type(index).__name__ == "Index" else index
                return isinstance(index, ast.Constant) and isinstance(index.value, int)
            return self._is_request(node.value)
        if isinstance(node, ast.Call):
            if self.resolve(node.func) in ("input", "str"):
                return True
            func = node.func
            if isinstance(func, ast.Attribute):
                if func.attr in STR_METHODS:
                    return self.is_text(func.value, at, seen)
                # request.args.get("q") gives None when "q" is missing: only a
                # text default makes the result certainly a str.
                if func.attr == "get" and self._is_request(func.value) and not node.keywords:
                    return len(node.args) == 2 and self.is_text(node.args[1], at, seen)
        return False

    def _fastapi_text(self, scope, param):
        """A FastAPI route parameter declared as str, required or with a text default.

        Any other parameter can receive None or another type (a default of None,
        a decorator that is not a FastAPI route, a call from other code).
        """
        if not isinstance(scope, FUNCTIONS) or "str" in self.bindings:
            return False
        if not (isinstance(param.annotation, ast.Name) and param.annotation.id == "str"):
            return False
        if not any(r.split(".")[0] == "fastapi" for reals in self.imports.values() for r in reals):
            return False
        if not any(isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute)
                   and d.func.attr in FASTAPI_VERBS for d in scope.decorator_list):
            return False
        a = scope.args
        if param in (a.vararg, a.kwarg):
            return False
        positional = a.posonlyargs + a.args
        defaults = dict(zip(positional[len(positional) - len(a.defaults):], a.defaults))
        defaults.update(zip(a.kwonlyargs, a.kw_defaults))
        default = defaults.get(param)
        return default is None or (isinstance(default, ast.Constant)
                                   and isinstance(default.value, str))

    def _is_request(self, node):
        """flask.request.args / .form, or Django request.GET / .POST."""
        if not isinstance(node, ast.Attribute) or not isinstance(node.value, ast.Name):
            return False
        if node.attr in ("args", "form"):
            return self.resolve(node.value) == "flask.request"
        django = any(r.split(".")[0] == "django" for reals in self.imports.values() for r in reals)
        return node.attr in ("GET", "POST") and node.value.id == "request" and django

    def driver(self, node, at, seen=()):
        """Database module that certainly created this connection or cursor."""
        if isinstance(node, ast.Call):
            name = self.resolve(node.func)
            if name and name.endswith(".connect") and name[:-8] in PLACEHOLDERS:
                return name[:-8]
            if isinstance(node.func, ast.Attribute) and node.func.attr == "cursor" and not node.args:
                if not node.keywords:
                    return self.driver(node.func.value, at, seen)
        elif isinstance(node, ast.Name) and node.id not in seen:
            found = {
                self.driver(value, at, seen + (node.id,)) if value is not None else None
                for _, value, _ in self.lookup(node.id, at)
            }
            if len(found) == 1:
                return found.pop()
        return None


def _parts(node):
    """An f-string or a + chain as a list of str (fixed text) and ast nodes (values)."""
    if isinstance(node, ast.Constant):
        return [node.value] if isinstance(node.value, str) else None
    if isinstance(node, ast.JoinedStr):
        parts = []
        for value in node.values:
            if isinstance(value, ast.Constant):
                parts.append(value.value)
            elif (value.conversion == -1 and value.format_spec is None
                  and isinstance(value.value, ast.Name)):
                parts.append(value.value)
            else:
                return None
        return parts
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _parts(node.left), _parts(node.right)
        return None if left is None or right is None else left + right
    if isinstance(node, ast.Name):
        return [node]
    return None


def _literal(text):
    """Python source for a str, with double quotes when that needs no escaping."""
    if text.isprintable() and '"' not in text and "\\" not in text:
        return '"%s"' % text
    return repr(text)


def _sql_template(text, mark):
    """Replace each quoted value '<MARK>' with the placeholder, or None.

    Only values compared with a column, or listed in VALUES, are accepted:
    placeholders cannot stand for table names, column names or SQL words.
    """
    if not re.match(r"\s*(SELECT|INSERT|UPDATE|DELETE)\b", text, re.I):
        return None
    if "?" in text or "--" in text or "/*" in text or "\\" in text:
        return None
    if mark == "%s" and "%" in text:
        return None
    pieces = text.split("'")
    if len(pieces) % 2 == 0:
        return None
    result = ""
    for index, piece in enumerate(pieces):
        if index % 2 == 0:
            if MARK in piece or re.search(r'[:@$"`\[\]]', piece):
                return None
            result += piece
        elif piece == MARK:
            # A doubled quote would make the two literals one.
            if index >= 2 and not pieces[index - 1]:
                return None
            if index + 2 < len(pieces) and not pieces[index + 1]:
                return None
            compared = re.search(r"(=|<|>|\bLIKE)\s*$", result, re.I)
            listed = re.search(r"\bVALUES\s*\(\s*(?:(?:\?|%s|\d+|'[^'()]*')\s*,\s*)*$", result, re.I)
            if not (compared or listed):
                return None
            result += mark
        elif MARK in piece:
            return None
        else:
            result += "'%s'" % piece
    return result


def _fix_sql(module, call, segment):
    if not (isinstance(call.func, ast.Attribute) and call.func.attr == "execute"):
        return None
    if len(call.args) != 1 or call.keywords:
        return None
    driver = module.driver(call.func.value, call)
    parts = _parts(call.args[0])
    if driver is None or parts is None:
        return None
    values = [p for p in parts if not isinstance(p, str)]
    if not values or any(MARK in p for p in parts if isinstance(p, str)):
        return None
    if not all(module.is_text(v, call) for v in values):
        return None
    mark = PLACEHOLDERS[driver]
    query = _sql_template("".join(p if isinstance(p, str) else MARK for p in parts), mark)
    if query is None:
        return None
    names = ", ".join(v.id for v in values) + ("," if len(values) == 1 else "")
    text = "%s(%s, (%s))" % (segment(call.func), _literal(query), names)
    return text, False, SQL_EXPLANATION.format(mark=mark)


def _argument_list(module, call, node):
    parts = _parts(node)
    if parts is None:
        return None
    values = [p for p in parts if not isinstance(p, str)]
    if not all(module.is_text(v, call) for v in values):
        return None
    if any(MARK in p for p in parts if isinstance(p, str)):
        return None
    text = "".join(p if isinstance(p, str) else MARK for p in parts)
    # Anything else (pipes, redirects, quotes, variables, globs) needs the shell.
    if not re.fullmatch(r"[A-Za-z0-9_./=:,+\- \x00]*", text):
        return None
    words = text.split()
    if not words or words[0] not in PROGRAMS:
        return None
    if any(MARK in w and w != MARK for w in words):
        return None
    remaining = iter(values)
    items = [next(remaining).id if w == MARK else _literal(w) for w in words]
    return "[%s]" % ", ".join(items)


def _fix_command(module, call, segment, rule):
    name = module.resolve(call.func)
    if not call.args or len(call.args) != 1:
        return None
    arguments = _argument_list(module, call, call.args[0])
    if arguments is None:
        return None
    if rule == "SEC004":
        # os.system returns a number; subprocess.run returns another kind of object.
        if name != "os.system" or call.keywords:
            return None
        if not isinstance(module.parents.get(call), ast.Expr):
            return None
        if "subprocess" in module.bindings:
            return None
        if module.imports.get("subprocess", {"subprocess"}) != {"subprocess"}:
            return None
        return "subprocess.run(%s)" % arguments, True, COMMAND_EXPLANATION
    if name not in SUBPROCESS_CALLS:
        return None
    kept = []
    shell = False
    for keyword in call.keywords:
        if keyword.arg == "shell":
            shell = isinstance(keyword.value, ast.Constant) and keyword.value.value is True
        elif keyword.arg in SAFE_KEYWORDS:
            kept.append("%s=%s" % (keyword.arg, segment(keyword.value)))
        else:
            return None
    if not shell:
        return None
    text = "%s(%s)" % (segment(call.func), ", ".join([arguments] + kept))
    return text, False, COMMAND_EXPLANATION


def _lines(source):
    """Lines with their endings, split the same way ast numbers them."""
    return re.findall(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+", source)


def _offset(lines, line, column):
    """ast columns count UTF-8 bytes; turn them into a position in the str."""
    before = sum(len(x) for x in lines[: line - 1])
    return before + len(lines[line - 1].encode("utf-8")[:column].decode("utf-8"))


def _add_import(source, tree, call_line):
    """Return (new source, line where the import went), or None.

    The line is 0 when a suitable import is already there.
    """
    for node in tree.body:
        if isinstance(node, ast.Import) and node.lineno < call_line:
            if any(a.name == "subprocess" and a.asname is None for a in node.names):
                return source, 0
    lines = _lines(source)
    head = 0
    for index, node in enumerate(tree.body):
        docstring = (index == 0 and isinstance(node, ast.Expr)
                     and isinstance(node.value, ast.Constant)
                     and isinstance(node.value.value, str))
        future = isinstance(node, ast.ImportFrom) and node.module == "__future__"
        if not (docstring or future):
            break
        head = index + 1
    if head:
        at = tree.body[head - 1].end_lineno
        if head < len(tree.body) and tree.body[head].lineno <= at:
            return None
    else:
        first = tree.body[0]
        decorators = getattr(first, "decorator_list", [])
        at = min([first.lineno] + [d.lineno for d in decorators]) - 1
    ending = re.search(r"\r\n|\r|\n", source)
    newline = ending.group() if ending else "\n"
    if at and not lines[at - 1].endswith(("\r", "\n")):
        lines[at - 1] += newline
    lines.insert(at, "import subprocess" + newline)
    return "".join(lines), at + 1


def _parse(source):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        compile(source, "<source>", "exec", dont_inherit=True)  # compiles, never runs
        return ast.parse(source)


def _make_fix(source, finding):
    rule = finding.get("rule")
    line = finding.get("line")
    if rule not in ("SEC003", "SEC004", "SEC009"):
        return None
    tree = _parse(source)
    module = _Module(tree)
    lines = _lines(source)

    def segment(node):
        start = _offset(lines, node.lineno, node.col_offset)
        return source[start:_offset(lines, node.end_lineno, node.end_col_offset)]

    def is_sink(node):
        if rule == "SEC009":
            return isinstance(node.func, ast.Attribute) and node.func.attr == "execute"
        name = module.resolve(node.func)
        return name == "os.system" if rule == "SEC004" else name in SUBPROCESS_CALLS

    calls = [n for n in ast.walk(tree)
             if isinstance(n, ast.Call) and n.lineno <= line <= n.end_lineno and is_sink(n)]
    if len(calls) != 1:
        return None
    call = calls[0]
    old = segment(call)
    # Rewriting a call on several lines could lose comments and layout.
    if call.lineno != call.end_lineno or "#" in old:
        return None
    # Extra parentheses around the argument would turn (query, values) into one tuple.
    if rule == "SEC009" and len(call.args) == 1:
        if (segment(call.func) + "(" + segment(call.args[0]) + ")").replace(" ", "") != old.replace(" ", ""):
            return None
    if rule == "SEC009":
        result = _fix_sql(module, call, segment)
    else:
        result = _fix_command(module, call, segment, rule)
    if result is None:
        return None
    text, needs_import, explanation = result
    start = _offset(lines, call.lineno, call.col_offset)
    new_source = source[:start] + text + source[start + len(old):]
    new_line = call.lineno
    if needs_import:
        added = _add_import(new_source, tree, call.lineno)
        if added is None:
            return None
        new_source, import_line = added
        if import_line:
            new_line += 1
            explanation += " The line 'import subprocess' loads the standard tool that runs programs."

    _parse(new_source)
    before = [f for f in flow.find_paths(source) if f["rule"] == rule]
    after = [f for f in flow.find_paths(new_source) if f["rule"] == rule]
    if len(after) >= len(before) or any(f["line"] == new_line for f in after):
        return None
    return {"new_source": new_source, "explanation": explanation}


def make_fix(source, finding):
    """Return {"new_source", "explanation"}, or None when no change is certain."""
    try:
        return _make_fix(source, finding)
    except (SyntaxError, ValueError, TypeError, KeyError, IndexError, RecursionError):
        return None
