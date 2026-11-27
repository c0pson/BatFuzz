"""Registry for functions marked as fuzzing targets."""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, overload
import functools
import inspect

from batfuzz.limits import check_timeout, parse_size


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
        timeout: Maximum execution time of one call in seconds, or ``None``
            for no limit.
        check_return: Whether return values are checked against the return
            type hint.
    """
    func: Callable[..., Any]
    file: str
    qualname: str
    iterations: int
    seeds: tuple[Mapping[str, Any], ...] = ()
    mem_limit: int | None = None
    timeout: float | None = None
    check_return: bool = True


_registry: dict[tuple[str, str], TargetFunc] = {}


@overload
def fuzz[**P, R](func: Callable[P, R], /) -> Callable[P, R]: ...


@overload
def fuzz[**P, R](*, iterations: int = 1000, seeds: Iterable[Mapping[str, Any]] = (), mem_limit: int | str | None = None, timeout: float | None = None, check_return: bool = True) -> Callable[[Callable[P, R]], Callable[P, R]]: ...


def fuzz[**P, R](func: Callable[P, R] | None = None, *, iterations: int = 1000, seeds: Iterable[Mapping[str, Any]] = (), mem_limit: int | str | None = None, timeout: float | None = None, check_return: bool = True) -> Callable[P, R] | Callable[[Callable[P, R]], Callable[P, R]]:
    """Register a function as a fuzzing target.

    Can be used as ``@fuzz`` or ``@fuzz(iterations=..., seeds=...,
    mem_limit=..., timeout=..., check_return=...)``. The function is registered under its
    resolved file path and qualified name, so registering the same function
    twice replaces the earlier entry. Both forms are typed with overloads, so type checkers
    keep the exact signature of the decorated function.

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
        timeout: Maximum execution time of a single call in seconds. A call
            running longer is interrupted and reported as a timeout finding,
            located where it was interrupted. ``None`` (the default) applies
            no limit. Supported on Linux and other POSIX systems.
        check_return: Whether every return value is checked against the
            function's return type hint. A value that does not match is
            reported as an invalid return finding. Functions without a return
            type hint are never checked. Defaults to ``True``.

    Returns:
        Callable[P, R] | Callable[[Callable[P, R]], Callable[P, R]]: The
        wrapped function when used directly as ``@fuzz``, or a decorator
        producing it when called with arguments.

    Raises:
        TypeError: If ``mem_limit`` or ``timeout`` has an unsupported type.
        ValueError: If ``mem_limit`` cannot be parsed, or ``mem_limit`` or
            ``timeout`` is not positive.
    """
    seeds = tuple(seeds)
    limit = None if mem_limit is None else parse_size(mem_limit)
    seconds = check_timeout(timeout)

    def decorator(f: Callable[P, R]) -> Callable[P, R]:
        """Record the function and return a metadata-preserving wrapper.

        Args:
            f: The function to register.

        Returns:
            Callable[P, R]: A wrapper calling ``f`` unchanged, with the same
            signature.
        """
        file = str(Path(inspect.getfile(f)).resolve())
        _registry[(file, f.__qualname__)] = TargetFunc(f, file, f.__qualname__, iterations, seeds, limit, seconds, check_return)

        @functools.wraps(f)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            """Call the original function with the given arguments.

            Args:
                *args: Positional arguments passed to the original function.
                **kwargs: Keyword arguments passed to the original function.

            Returns:
                R: The return value of the original function.
            """
            return f(*args, **kwargs)

        return wrapper

    return decorator(func) if func is not None else decorator
