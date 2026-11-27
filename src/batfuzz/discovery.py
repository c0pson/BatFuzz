"""Discover and load Python files for fuzzing."""

from collections.abc import Iterable, Iterator
from pathlib import Path
from types import ModuleType
import hashlib
import importlib.util
import os
import sys


def collect_files(paths: Iterable[str | os.PathLike[str]]) -> Iterator[Path]:
    """Yield Python files found in the given paths.

    Directories are searched recursively, with results yielded in sorted order.
    Non-directory paths are yielded as-is.

    Args:
        paths: File or directory paths to inspect.

    Yields:
        Path: Each discovered Python file or provided non-directory path.
    """
    for p in map(Path, paths):
        if p.is_dir():
            yield from sorted(p.rglob("*.py"))
        else:
            yield p


def load_file(path: str | os.PathLike[str]) -> ModuleType:
    """Load a Python file as a uniquely named module.

    The module name is derived from a hash of the resolved path, so files
    with the same name in different directories do not collide. Loaded
    modules are cached in ``sys.modules``; the file's parent directory is
    added to ``sys.path`` before execution, so the file can import its
    neighbours.

    Args:
        path: Path to the Python file to load.

    Returns:
        ModuleType: The loaded module.

    Raises:
        ImportError: If no module can be created from the file, for example
            because it does not exist.
    """
    path = Path(path).resolve()
    name = "batfuzz_target_" + hashlib.md5(str(path).encode()).hexdigest()[:8]
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path} as a Python module")
    sys.path.insert(0, str(path.parent))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module
