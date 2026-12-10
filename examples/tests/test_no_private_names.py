"""Boundary test: examples must not import the keysteward package.

Examples are read-and-discard programs that run the installed client as a
subprocess, so importing `keysteward` (public or private) would break the
boundary between shipped tool and example. `private_uses` flags private
names; `package_imports` flags any import from the package at all.
"""

import ast
import pathlib

import pytest

HERE = pathlib.Path(__file__).resolve().parent
EXAMPLES_DIR = HERE.parent

PRIVATE_CASES = {
    "import module": ("import keysteward._x\n", ["keysteward._x"]),
    "from package private": ("from keysteward import _x\n", ["keysteward._x"]),
    "from private module": ("from keysteward._x import y\n", ["keysteward._x"]),
    "from nested private": (
        "from keysteward.client import _helper\n",
        ["keysteward.client._helper"],
    ),
    "attribute chain": ("keysteward._x\n", ["keysteward._x"]),
    "import_module string": (
        'importlib.import_module("keysteward._x")\n',
        ["keysteward._x"],
    ),
    "__import__ string": ('__import__("keysteward._x")\n', ["keysteward._x"]),
    "import_module nested private": (
        'importlib.import_module("keysteward.client._helper")\n',
        [],
    ),
}

PUBLIC_OK = [
    "import keysteward\n",
    "from keysteward import client\n",
    "from keysteward.client import Client\n",
    "keysteward.client.Client()\n",
    'importlib.import_module("keysteward")\n',
    'importlib.import_module("keysteward.client")\n',
    "import other._x\n",
    'importlib.import_module("notkeysteward._x")\n',
    "x = 1\nprint(x)\n",
]


def _imports(source: str) -> list[tuple[str, list[str], str]]:
    """(module, names, alias-as-source) for every import statement."""
    out: list[tuple[str, list[str], str]] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                out.append((alias.name, [], alias.asname or alias.name))
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            out.append((node.module, [a.name for a in node.names], None))
    return out


def private_uses(source: str) -> list[str]:
    """Modules/names that touch a private name of the keysteward package."""
    tree = ast.parse(source)
    found: list[str] = []
    for module, names, _ in _imports(source):
        if module == "keysteward":
            found.extend(f"keysteward.{n}" for n in names if n.startswith("_"))
        elif module.startswith("keysteward."):
            found.extend(f"{module}.{n}" for n in names if n.startswith("_"))
            if module.split(".")[1].startswith("_"):
                found.append(module)
    # attribute chains rooted at the name `keysteward`
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    if "keysteward" in names:
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                root = node
                while isinstance(root, ast.Attribute):
                    root = root.value
                if isinstance(root, ast.Name) and root.id == "keysteward":
                    parts: list[str] = []
                    cur = node
                    while isinstance(cur, ast.Attribute):
                        parts.append(cur.attr)
                        cur = cur.value
                    chain = ".".join(reversed(parts))
                    if chain.split(".")[0].startswith("_"):
                        found.append(f"keysteward.{chain}")
    # dynamic imports naming a private submodule
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "import_module"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            dyn = [node.args[0].value]
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "__import__"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            dyn = [node.args[0].value]
        else:
            continue
        for name in dyn:
            if name == "keysteward":
                continue
            rest = (
                name[len("keysteward.") :] if name.startswith("keysteward.") else None
            )
            if rest and rest.split(".")[0].startswith("_"):
                found.append(name)
    return sorted(set(found))


def package_imports(source: str) -> list[str]:
    """Every module name imported that is `keysteward` or starts with `keysteward.`."""
    out = []
    for module, _names, _ in _imports(source):
        if module == "keysteward" or module.startswith("keysteward."):
            out.append(module)
    return sorted(set(out))


def _py_files() -> list[pathlib.Path]:
    return sorted(p for p in EXAMPLES_DIR.rglob("*.py") if p.is_file())


@pytest.mark.parametrize(
    ("snippet", "expected"),
    list(PRIVATE_CASES.values()),
    ids=list(PRIVATE_CASES),
)
def test_private_uses_flags(snippet, expected):
    assert private_uses(snippet) == expected


@pytest.mark.parametrize("snippet", PUBLIC_OK, ids=lambda s: s.strip()[:40])
def test_private_uses_allows_public(snippet):
    assert private_uses(snippet) == []


@pytest.mark.parametrize("snippet", PUBLIC_OK, ids=lambda s: s.strip()[:40])
def test_package_imports_lists_public(snippet):
    if snippet.startswith(("import keysteward", "from keysteward")):
        assert package_imports(snippet)
    else:
        assert package_imports(snippet) == []


def test_examples_have_no_private_uses():
    files = _py_files()
    sources = {p: p.read_text(encoding="utf-8") for p in files}
    for path, source in sources.items():
        assert private_uses(source) == [], f"{path.name} uses private names"
        assert package_imports(source) == [], f"{path.name} imports the package"


def test_positive_control_examples_are_found():
    """The scan must at least see the two example programs and their tests."""
    files = _py_files()
    names = {p.name for p in files}
    assert {
        "ks_exec.py",
        "ks_http_adapter.py",
        "test_ks_exec.py",
        "test_ks_http_adapter_guard.py",
    } <= names
