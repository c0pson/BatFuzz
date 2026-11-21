"""Registry for functions marked as fuzzing targets."""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
import functools
import inspect

from batfuzz.limits import parse_size


@dataclass(frozen=True)
class TargetFunc:
    """Metadata for a registered fuzzing target.

    Attributes:
        func: The target function.
        file: The resolved path to the file containing the function.
        qualname: The function's qualified name.
        iterations: The number of times the function is executed.
        seeds: Initial inputs, each mapping parameter names to values.
        mem_limit: Memory the target may use in bytes, or ``None`` for no
            limit.
    """
    func: Callable[..., Any]
    file: str
    qualname: str
    iterations: int
    seeds: tuple[Mapping[str, Any], ...] = ()
    mem_limit: int | None = None


_registry: dict[tuple[str, str], TargetFunc] = {}


def fuzz(func: Callable[..., Any] | None = None, *, iterations: int = 1000, seeds: Iterable[Mapping[str, Any]] = (), mem_limit: int | str | None = None) -> Any:
    """Register a function as a fuzzing target.

    Can be used as ``@fuzz`` or ``@fuzz(iterations=..., seeds=...,
    mem_limit=...)``. The function is registered under its resolved file
    path and qualified name, so registering the same function twice replaces
    the earlier entry.

    Args:
        func: The function to register, when used without decorator arguments.
        iterations: The number of times the function is executed. Defaults
            to 1000.
        seeds: Initial inputs placed in the first generation, each mapping
            parameter names to argument values.
        mem_limit: Memory the target may allocate per worker, as bytes or a
            string such as ``"64M"`` or ``"1G"`` (see ``parse_size``). An
            input exceeding it is reported as a memory finding. ``None``
            (the default) applies no limit. Supported on Linux only.

    Returns:
        A decorator when called with arguments, or the wrapped function when
        used directly as a decorator.

    Raises:
        TypeError: If ``mem_limit`` has an unsupported type.
        ValueError: If ``mem_limit`` cannot be parsed or is not positive.
    """
    seeds = tuple(seeds)
    limit = None if mem_limit is None else parse_size(mem_limit)

    def decorator(f: Callable[..., Any]) -> Callable[..., Any]:
        """Record the function and return a metadata-preserving wrapper.

        Args:
            f: The function to register.

        Returns:
            Callable[..., Any]: A wrapper calling ``f`` unchanged.
        """
        file = str(Path(inspect.getfile(f)).resolve())
        _registry[(file, f.__qualname__)] = TargetFunc(f, file, f.__qualname__, iterations, seeds, limit)

        @functools.wraps(f)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            """Call the original function with the given arguments."""
            return f(*args, **kwargs)

        return wrapper

    return decorator(func) if func is not None else decorator
