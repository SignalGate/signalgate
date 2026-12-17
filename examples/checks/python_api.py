"""The API-name check of the Python examples (make check-examples).

py_compile proves an example's syntax; this proves the names it uses of the
client in this checkout (clients/python): every name imported from
signalgate_oss exists, every attribute it reads of the module, of a Client
(or another class of the module), of a value a method returns (the
CheckResult of check()) or of such a class exists, and every call of one of
them binds to its signature (the positional arguments and the keyword
names). An example must build a Client and call its check() and log(). The
example is parsed, never imported, so Flask need not be installed.

    python3 -I examples/checks/python_api.py examples/python/app.py
"""

from __future__ import annotations

import ast
import inspect
import sys
import typing
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "clients" / "python"))

import signalgate_oss  # noqa: E402

MODULE = "signalgate_oss"

# A type is ("module",), ("value", obj) for an object of the module (a class
# or a function), ("instance", cls) or ("method", cls, name); None is unknown.
Type = tuple


class Checker:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        self.names: dict[str, Type] = {}
        self.errors: list[str] = []
        self.calls: set[str] = set()

    def error(self, node: ast.AST, msg: str) -> None:
        line = getattr(node, "lineno", 0)
        col = getattr(node, "col_offset", 0)
        self.errors.append(f"{self.path}:{line}:{col + 1}: {msg}")

    def run(self) -> list[str]:
        self.imports()
        # Bindings are flow-insensitive: a name keeps the type of what it is
        # assigned anywhere in the file (twice, so a name bound from
        # another name settles).
        for _ in range(2):
            for node in ast.walk(self.tree):
                if isinstance(node, ast.Assign):
                    t = self.type_of(node.value)
                    for target in node.targets:
                        if isinstance(target, ast.Name) and t is not None:
                            self.names[target.id] = t
                elif isinstance(node, ast.withitem) and isinstance(node.optional_vars, ast.Name):
                    t = self.type_of(node.context_expr)
                    if t is not None:
                        self.names[node.optional_vars.id] = t
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Attribute):
                self.check_attribute(node)
            elif isinstance(node, ast.Call):
                self.check_call(node)
        if not any(t[0] == "instance" and t[1] is signalgate_oss.Client for t in self.names.values()):
            self.errors.append(f"{self.path}: builds no signalgate_oss.Client")
        for method in ("check", "log"):
            if f"Client.{method}" not in self.calls:
                self.errors.append(f"{self.path}: never calls Client.{method}()")
        return self.errors

    def imports(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == MODULE:
                        self.names[alias.asname or MODULE] = ("module",)
            elif isinstance(node, ast.ImportFrom) and node.module == MODULE:
                for alias in node.names:
                    if not hasattr(signalgate_oss, alias.name):
                        self.error(node, f"signalgate_oss has no name {alias.name!r}")
                        continue
                    self.names[alias.asname or alias.name] = ("value", getattr(signalgate_oss, alias.name))

    def type_of(self, node: ast.AST) -> Type | None:
        if isinstance(node, ast.Name):
            return self.names.get(node.id)
        if isinstance(node, ast.Attribute):
            base = self.type_of(node.value)
            if base is None:
                return None
            if base[0] == "module":
                obj = getattr(signalgate_oss, node.attr, None)
                return None if obj is None else ("value", obj)
            if base[0] in ("instance", "value") and inspect.isclass(base[1]):
                cls = base[1]
                member = inspect.getattr_static(cls, node.attr, None)
                if base[0] == "instance" and inspect.isfunction(member):
                    return ("method", cls, node.attr)
            return None
        if isinstance(node, ast.Call):
            f = self.type_of(node.func)
            if f is None:
                return None
            if f[0] == "value" and inspect.isclass(f[1]):
                return ("instance", f[1])
            if f[0] == "method":
                ret = self.return_type(getattr(f[1], f[2]))
                return None if ret is None else ("instance", ret)
            if f[0] == "value" and callable(f[1]):
                ret = self.return_type(f[1])
                return None if ret is None else ("instance", ret)
        return None

    @staticmethod
    def return_type(fn: Any) -> type | None:
        try:
            ret = typing.get_type_hints(fn).get("return")
        except Exception:  # an annotation that does not resolve: unknown
            return None
        return ret if inspect.isclass(ret) and ret.__module__.startswith(MODULE) else None

    def check_attribute(self, node: ast.Attribute) -> None:
        base = self.type_of(node.value)
        if base is None:
            return
        if base[0] == "module":
            if not hasattr(signalgate_oss, node.attr):
                self.error(node, f"signalgate_oss has no name {node.attr!r}")
        elif base[0] in ("instance", "value") and inspect.isclass(base[1]):
            cls = base[1]
            fields = getattr(cls, "__dataclass_fields__", {})
            if not hasattr(cls, node.attr) and node.attr not in fields:
                self.error(node, f"{cls.__name__} has no attribute {node.attr!r}")

    def check_call(self, node: ast.Call) -> None:
        f = self.type_of(node.func)
        if f is None:
            return
        if f[0] == "method":
            target, label, extra = getattr(f[1], f[2]), f"{f[1].__name__}.{f[2]}", [None]
        elif f[0] == "value" and callable(f[1]):
            target, label, extra = f[1], getattr(f[1], "__name__", "?"), []
        else:
            return
        self.calls.add(label)
        if any(isinstance(a, ast.Starred) for a in node.args) or any(k.arg is None for k in node.keywords):
            return
        try:
            sig = inspect.signature(target)
        except (TypeError, ValueError):
            return
        try:
            sig.bind(*extra, *([None] * len(node.args)), **{k.arg: None for k in node.keywords if k.arg})
        except TypeError as e:
            self.error(node, f"{label}() does not take these arguments: {e}")


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: python_api.py FILE.py...", file=sys.stderr)
        return 2
    errors: list[str] = []
    for name in argv:
        errors += Checker(Path(name)).run()
    for e in errors:
        print(e, file=sys.stderr)
    if errors:
        return 1
    files = "1 file uses" if len(argv) == 1 else f"{len(argv)} files use"
    print(f"python_api: {files} only names the signalgate_oss client has")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
