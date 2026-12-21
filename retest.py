"""48-hour retest: a changed exercise for each concept, judged without running it.

An answer passes only if flow.find_paths reports nothing AND the program still
does the same job with the user's value.
"""

import ast
import random
import re

import flow

_TABLES = (
    ("books", "title"), ("members", "nickname"), ("orders", "customer"),
    ("movies", "director"), ("pets", "species"), ("cities", "country"),
)
_PROGRAMS = ("ping", "nslookup", "tracert", "traceroute")
_FOLDERS = ("recipes", "invoices", "letters", "photos", "reports", "lessons")
_VARIABLES = {
    "sql": ("wanted", "search_text", "typed_value", "chosen", "lookup"),
    "command": ("host", "server", "address", "site", "machine"),
    "path": ("file_name", "document", "choice", "requested", "item"),
}
_SOURCES = ("input", "argv")


def _pick(concept, rng):
    """Choose the names and values of one exercise."""
    if concept not in _VARIABLES:
        raise ValueError("concept must be sql, command or path")
    parts = {"variable": rng.choice(_VARIABLES[concept]), "source": rng.choice(_SOURCES)}
    if concept == "sql":
        parts["table"], parts["column"] = rng.choice(_TABLES)
        parts["database"] = rng.choice(("shop.db", "club.db", "school.db", "town.db"))
    elif concept == "command":
        parts["program"] = rng.choice(_PROGRAMS)
    else:
        parts["folder"] = rng.choice(_FOLDERS)
    parts["style"] = rng.randrange(2)
    return parts


def make_exercise(concept, seed=None):
    """Build an unsafe program that the learner has to repair."""
    p = _pick(concept, random.Random(seed))
    name = p["variable"]
    if p["source"] == "input":
        imports, read = [], '{} = input("Type a value: ")'.format(name)
    else:
        imports, read = ["import sys"], "{} = sys.argv[1]".format(name)
    if concept == "sql":
        imports.append("import sqlite3")
        start = "SELECT * FROM {} WHERE {} = ".format(p["table"], p["column"])
        if p["style"]:
            query = 'f"' + start + "'{" + name + "}'\""
        else:
            query = '"' + start + "'\" + " + name + " + \"'\""
        body = [
            read,
            'connection = sqlite3.connect("{}")'.format(p["database"]),
            "cursor = connection.cursor()",
            "cursor.execute({})".format(query),
            "print(cursor.fetchall())",
        ]
        task = "This program searches a database. SQL is the language used to ask a database for data."
    elif concept == "command":
        if p["style"]:
            imports.append("import subprocess")
            run = 'subprocess.run("{} " + {}, shell=True)'.format(p["program"], name)
        else:
            imports.append("import os")
            run = 'os.system("{} " + {})'.format(p["program"], name)
        body = [read, run]
        task = (
            "This program starts the network tool '{}'. A shell is the program "
            "that reads and runs command lines.".format(p["program"])
        )
    else:
        imports.append("import os")
        if p["style"]:
            target = '"{}/" + {}'.format(p["folder"], name)
        else:
            target = 'os.path.join("{}", {})'.format(p["folder"], name)
        body = [read, "with open({}) as handle:".format(target), "    print(handle.read())"]
        task = (
            "This program shows a file from the folder '{}'. A path is the address "
            "of a file, and '..' in a path means 'go up one folder'.".format(p["folder"])
        )
    prompt = (
        task + " The value typed by the user can change what the program does. "
        "Write the whole program again so it does the same job safely. "
        "Keep using the value from the user."
    )
    return {"concept": concept, "prompt": prompt, "code": "\n".join(imports + [""] + body) + "\n"}


# --- Static reading of a program (nothing is ever run) ---------------------

class _Value:
    """What we know about a value: does it come from the user, is it still raw?"""

    def __init__(self, user=False, raw=False, words=frozenset(), items=None):
        self.user, self.raw, self.words, self.items = user, raw, words, items


def _merge(values):
    values = list(values)
    words = frozenset().union(*[v.words for v in values]) if values else frozenset()
    lists = [v.items for v in values if v.items is not None]
    return _Value(any(v.user for v in values), any(v.raw for v in values), words,
                  lists[0] if len(lists) == 1 else None)


_CLEANERS = {
    "int", "float", "shlex.quote", "os.path.basename", "posixpath.basename",
    "ntpath.basename", "werkzeug.utils.secure_filename", "werkzeug.secure_filename",
}
_SHELL_CALLS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}
_RUN_CALLS = {"subprocess." + n for n in ("run", "call", "check_call", "check_output", "Popen")}
_SHELLS = {"sh", "bash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh",
           "/bin/sh", "/bin/bash"}


class _Reader:
    """Follows the statements in order and notes every dangerous operation."""

    def __init__(self, tree):
        self.names = {}
        self.functions = {}
        self.sinks = []
        self.active = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        self.names[alias.asname] = alias.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    self.names[alias.asname or alias.name] = node.module + "." + alias.name
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions[node.name] = node
        self.returns = []
        self.block(tree.body, {})

    def dotted(self, node):
        if isinstance(node, ast.Name):
            return self.names.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self.dotted(node.value)
            return base + "." + node.attr if base else ""
        return ""

    def block(self, statements, env):
        for statement in statements:
            self.statement(statement, env)

    def bind(self, target, value, env):
        if isinstance(target, ast.Name):
            env[target.id] = value
        else:
            for child in ast.iter_child_nodes(target):
                if isinstance(child, ast.expr) and not isinstance(target, (ast.Attribute, ast.Subscript)):
                    self.bind(child, value, env)

    def statement(self, node, env):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            if node.value is None:
                return
            value = self.value(node.value, env)
            for target in getattr(node, "targets", None) or [node.target]:
                self.bind(target, value, env)
        elif isinstance(node, ast.AugAssign):
            value = _merge([self.value(node.target, env), self.value(node.value, env)])
            self.bind(node.target, value, env)
        elif isinstance(node, ast.If):
            self.value(node.test, env)
            first, second = dict(env), dict(env)
            self.block(node.body, first)
            self.block(node.orelse, second)
            for key in set(first) | set(second):
                env[key] = _merge([b[key] for b in (first, second) if key in b])
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            self.bind(node.target, self.value(node.iter, env), env)
            self.block(node.body + node.orelse, env)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                value = self.value(item.context_expr, env)
                if item.optional_vars is not None:
                    self.bind(item.optional_vars, value, env)
            self.block(node.body, env)
        elif isinstance(node, ast.Return):
            if node.value is not None:
                self.returns.append(self.value(node.value, env))
        else:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self.value(child, env)
                elif isinstance(child, ast.stmt):
                    self.statement(child, env)
                else:  # for example "except" blocks
                    self.block([c for c in ast.iter_child_nodes(child) if isinstance(c, ast.stmt)], env)

    def value(self, node, env):
        if isinstance(node, ast.Constant):
            return _Value(words=frozenset([node.value]) if isinstance(node.value, str) else frozenset())
        if isinstance(node, ast.Name):
            return env.get(node.id, _Value())
        if isinstance(node, ast.Attribute):
            full = self.dotted(node)
            if full == "sys.argv" or full.startswith(("request.", "flask.request.")):
                return _Value(True, True)
            inner = self.value(node.value, env)
            if node.attr == "name":  # Path(...).name keeps only the last part
                return _Value(inner.user, False, inner.words)
            return inner
        if isinstance(node, ast.Call):
            return self.call(node, env)
        if isinstance(node, (ast.List, ast.Tuple)):
            items = [self.value(e, env) for e in node.elts]
            merged = _merge(items)
            merged.items = items
            return merged
        if isinstance(node, ast.BinOp):
            left, right = self.value(node.left, env), self.value(node.right, env)
            merged = _merge([left, right])
            merged.items = None
            if left.items is not None and right.items is not None:
                merged.items = left.items + right.items
            return merged
        return _merge([self.value(c, env) for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr)])

    def call(self, node, env):
        name = self.dotted(node.func)
        args = [self.value(a, env) for a in node.args]
        keywords = {k.arg: self.value(k.value, env) for k in node.keywords}
        receiver = _Value()
        if isinstance(node.func, ast.Attribute):
            receiver = self.value(node.func.value, env)
        everything = _merge(args + list(keywords.values()) + [receiver])
        everything.items = None

        if name in ("input", "builtins.input"):
            return _Value(True, True)
        if name in _CLEANERS:
            return _Value(everything.user, False, everything.words)
        self.note_sink(node, name, args, keywords, receiver)

        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            if node.func.attr in ("append", "extend"):
                old = env.get(node.func.value.id, _Value(items=[]))
                merged = _merge([old] + args)
                extra = args if node.func.attr == "append" else (args[0].items or args if args else [])
                merged.items = None if old.items is None else old.items + list(extra)
                env[node.func.value.id] = merged

        if isinstance(node.func, ast.Name) and name in self.functions and name not in self.active:
            function = self.functions[name]
            local = dict(env)
            parameters = [a.arg for a in function.args.args]
            for parameter in parameters:
                local[parameter] = _Value()
            local.update(zip(parameters, args))
            local.update({k: v for k, v in keywords.items() if k})
            saved, self.returns = self.returns, []
            self.active.add(name)
            self.block(function.body, local)
            self.active.discard(name)
            result, self.returns = _merge(self.returns), saved
            return result
        return everything

    def note_sink(self, node, name, args, keywords, receiver):
        first = args[0] if args else None
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        if method in ("execute", "executemany") and first is not None:
            params = args[1] if len(args) > 1 else keywords.get("parameters")
            self.sinks.append(("sql", first, params, False))
        elif name in _SHELL_CALLS or name in _RUN_CALLS:
            command = first or keywords.get("args") or keywords.get("cmd")
            if command is None:
                return
            shell = name in _SHELL_CALLS
            for keyword in node.keywords:
                if keyword.arg == "shell":
                    off = isinstance(keyword.value, ast.Constant) and not keyword.value.value
                    shell = shell or not off
            self.sinks.append(("command", command, None, shell))
        elif name in ("open", "io.open", "builtins.open"):
            target = first or keywords.get("file")
            if target is not None:
                self.sinks.append(("path", target, None, False))
        elif method in ("open", "read_text", "read_bytes"):
            self.sinks.append(("path", receiver, None, False))


def _has_path_check(tree):
    """Is there a check on the value? (flow decides if the check really protects.)"""
    called = set()
    allow_list = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            function = node.func
            called.add(getattr(function, "attr", getattr(function, "id", "")))
        elif isinstance(node, ast.If):
            allow_list = allow_list or any(
                isinstance(op, (ast.In, ast.NotIn))
                for part in ast.walk(node.test) if isinstance(part, ast.Compare)
                for op in part.ops
            )
    if allow_list or called & {"isalnum", "isalpha", "isdigit", "isidentifier", "fullmatch"}:
        return True
    # Or: a normalised path that is then compared with the allowed folder.
    return bool(called & {"realpath", "resolve", "abspath", "normpath"}) and bool(
        called & {"startswith", "commonpath", "is_relative_to", "relative_to"}
    )


def _job_word(concept, words):
    """The table, tool or folder that the program works with."""
    text = "\n".join(sorted(words))
    if concept == "sql":
        found = re.search(r"\bFROM\s+(\w+)", text, re.IGNORECASE)
    else:
        options = _PROGRAMS if concept == "command" else _FOLDERS
        found = re.search(r"\b(" + "|".join(options) + r")\b", text)
    return found.group(1) if found else None


_GONE = {
    "sql": "The program no longer sends the user's value to the database. ",
    "command": "The program no longer starts the tool with the user's value. ",
    "path": "The program no longer opens the file the user asked for. ",
}
_HINTS = {
    "sql": "Use a parameterised query: write ? in the SQL text and give the value "
           "separately, so the database never reads it as a command.",
    "command": "Use an argument list without shell=True: each part of the command is "
               "a separate item, so the value cannot add new commands.",
    "path": "Use os.path.basename: it keeps only the last part of a path, so the "
            "value cannot leave the folder.",
}


def _problem(concept, tree, job):
    """Return why the program is not acceptable, or None."""
    sinks = [s for s in _Reader(tree).sinks if s[0] == concept]
    used = False
    for _, target, params, shell in sinks:
        words = target.words
        if concept == "sql":
            if target.raw:
                return "The user's value is still part of the SQL text. " + _HINTS[concept]
            uses = target.user
            if params is not None and params.user:
                if not any(re.search(r"\?|%s|:\w|\$\d", w) for w in words):
                    return "You give a value to the query, but the SQL text has no placeholder. " + _HINTS[concept]
                uses = True
        elif concept == "command":
            items = target.items
            if shell:
                if target.raw:
                    return "A shell still reads the user's value as part of a command. " + _HINTS[concept]
            elif items is None:
                if target.user:
                    return "The command is still one long text. " + _HINTS[concept]
            elif items:
                if items[0].user:
                    return "The user can choose which program starts. " + _HINTS[concept]
                if items[0].words & _SHELLS and target.raw:
                    return "You start a shell and give it the user's value. " + _HINTS[concept]
            uses = target.user
        else:
            if target.raw and not _has_path_check(tree):
                return "The user can still choose a file outside the folder. " + _HINTS[concept]
            uses = target.user
        if uses and (job is None or job in "\n".join(words)):
            used = True
    if not used:
        return _GONE[concept] + (
            "Deleting the line or writing a fixed value is not a fix. " + _HINTS[concept]
        )
    return None


def check_answer(exercise, answer_code):
    """Judge the answer by reading it. It is never executed."""
    concept = exercise["concept"]
    if concept not in _HINTS:
        raise ValueError("concept must be sql, command or path")
    try:
        tree = ast.parse(answer_code)
        findings = flow.find_paths(answer_code)
        if findings:
            finding = findings[0]
            return False, "Not safe yet: line {} still has a problem. {}".format(
                finding["line"], _HINTS.get(finding["kind"], _HINTS[concept]))
        original = _Reader(ast.parse(exercise["code"]))
        words = frozenset().union(*[s[1].words for s in original.sinks if s[0] == concept] or [frozenset()])
        problem = _problem(concept, tree, _job_word(concept, words))
    except (SyntaxError, ValueError):
        return False, "Python cannot read this program. Check the syntax (the writing rules of Python)."
    except RecursionError:
        return False, "This program is too complex to check. Write a shorter one."
    if problem:
        return False, problem
    return True, "Passed. The program still does its job, and the user's value can no longer change what it does."
