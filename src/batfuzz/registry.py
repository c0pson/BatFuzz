"""Registry for functions marked as fuzzing targets."""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import functools
import inspect

@dataclass(frozen=True)
class TargetFunc:
    """Metadata for a registered fuzzing target.

    Attributes:
        func: The target function.
        file: The resolved path to the file containing the function.
        qualname: The function's qualified name.
        iterations: The number of fuzzing iterations to run.
    """

    func: object
    file: str
    qualname: str
    iterations: int

_registry: dict[tuple[str, str], TargetFunc] = {}

def fuzz(func=None, *, iterations: int=1000):
    """Register a function as a fuzzing target.

    Can be used as ``@fuzz`` or ``@fuzz(iterations=...)``.

    Args:
        func: The function to register, when used without decorator arguments.
        iterations: The number of fuzzing iterations to run. Defaults to 1000.

    Returns:
        A decorator when called with arguments, or the wrapped function when
        used directly as a decorator.
    """

    def decorator(f: Callable):
        """Record the function and return a metadata-preserving wrapper."""
        file = str(Path(inspect.getfile(f)).resolve())
        _registry[(file, f.__qualname__)] = TargetFunc(f, file, f.__qualname__, iterations)
        @functools.wraps(f)
        def wrapper(*args, **kwargs):
            return f(*args, **kwargs)
        return wrapper
    return decorator(func) if func is not None else decorator
