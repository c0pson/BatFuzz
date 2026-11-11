"""Discover and load Python files for fuzzing."""

from pathlib import Path
import importlib.util
import hashlib
import sys

def collect_files(paths):
    """Yield Python files found in the given paths.
    
    Directories are searched recursively, with results yielded in sorted order.
    Non-directory paths are yielded as-is.

    Args:
        paths: Iterable of file or directory paths to inspect.

    Yields:
        Path: Each discovered Python file or provided non-directory path.
    """
    for p in map(Path, paths):
        if p.is_dir():
            yield from sorted(p.rglob("*.py"))
        else:
            yield p

def load_file(path):
    """Load a Python file as a uniquely named module.

    The module name is derived from the resolved path. Loaded modules are
    cached in ``sys.modules``; the file's parent directory is added to
    ``sys.path`` before execution.

    Args:
        path: Path to the Python file to load.

    Returns:
        The loaded module.
    """
    path = Path(path).resolve()
    name = "batfuzz_target_" + hashlib.md5(str(path).encode()).hexdigest()[:8]
    if name in sys.modules:
        return sys.modules[name]
    sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module
