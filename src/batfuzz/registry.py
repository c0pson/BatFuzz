"""Registry for functions marked as fuzzing targets."""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import UnionType
from typing import Any, TypeAliasType, overload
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
        types: Explicit types of the fuzzed parameters in declaration order,
            overriding the type hints, or ``None`` to use the type hints.
            Each is a class, a union such as ``int | str`` or a ``type``
            alias.
        minimize: Maximum number of executions spent minimizing the input
            of each finding, ``0`` disables minimization.
    """
    func: Callable[..., Any]
    file: str
    qualname: str
    iterations: int
    seeds: tuple[Mapping[str, Any], ...] = ()
    mem_limit: int | None = None
    timeout: float | None = None
    check_return: bool = True
    types: tuple[Any, ...] | None = None
    minimize: int = 1000


_registry: dict[tuple[str, str], TargetFunc] = {}

_TYPE_LIKE = (type, UnionType, TypeAliasType)
"""Kinds of objects accepted as explicit parameter types: classes, unions and ``type`` aliases."""


@overload
def fuzz[**P, R](func: Callable[P, R], /) -> Callable[P, R]: ...


@overload
def fuzz[**P, R](*, types: Iterable[Any] | Any | None = None, iterations: int = 1000, seeds: Iterable[Mapping[str, Any]] = (), mem_limit: int | str | None = None, timeout: float | None = None, check_return: bool = True, minimize: int = 1000) -> Callable[[Callable[P, R]], Callable[P, R]]: ...


def fuzz[**P, R](func: Callable[P, R] | None = None, *, types: Iterable[Any] | Any | None = None, iterations: int = 1000, seeds: Iterable[Mapping[str, Any]] = (), mem_limit: int | str | None = None, timeout: float | None = None, check_return: bool = True, minimize: int = 1000) -> Callable[P, R] | Callable[[Callable[P, R]], Callable[P, R]]:
    """Register a function as a fuzzing target.

    Can be used as ``@fuzz`` or ``@fuzz(types=..., iterations=...,
    seeds=..., mem_limit=..., timeout=..., check_return=...,
    minimize=...)``. The function is registered under its
    resolved file path and qualified name, so registering the same function
    twice replaces the earlier entry. Both forms are typed with overloads, so type checkers
    keep the exact signature of the decorated function.

    Args:
        func: The function to register, when used without decorator arguments.
        types: Explicit types of the fuzzed parameters, one per parameter in
            declaration order (``*args`` and ``**kwargs`` excluded), for
            example ``(int, str)``. A union such as ``(int | str, bytes)``
            fuzzes its parameter with values of all member types, see
            ``UnionGene``. A single class, union or alias may be given
            without a tuple. They override the type hints, so untyped
            functions can be fuzzed too, and parameters with a default value
            are fuzzed as well. ``None`` (the default) uses the type hints.
            A count not matching the parameters is reported when the target
            is fuzzed. The return type is still taken from the type hint.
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
        minimize: Maximum number of executions spent on minimizing the
            input of each finding (except timeouts) after fuzzing, so the
            report shows a simpler input that still triggers the same
            finding. ``0`` disables minimization. Defaults to 1000.

    Returns:
        Callable[P, R] | Callable[[Callable[P, R]], Callable[P, R]]: The
        wrapped function when used directly as ``@fuzz``, or a decorator
        producing it when called with arguments.

    Raises:
        TypeError: If ``types`` contains something that is not a class,
            union or ``type`` alias,
            ``mem_limit`` or ``timeout`` has an unsupported type, or
            ``minimize`` is not an integer.
        ValueError: If ``mem_limit`` cannot be parsed, ``mem_limit`` or
            ``timeout`` is not positive, or ``minimize`` is negative.
    """
    seeds = tuple(seeds)
    explicit = None if types is None else (types,) if isinstance(types, _TYPE_LIKE) else tuple(types)
    for tp in explicit or ():
        if not isinstance(tp, _TYPE_LIKE):
            raise TypeError(f"types must contain classes, unions or type aliases, got {tp!r}")
    limit = None if mem_limit is None else parse_size(mem_limit)
    seconds = check_timeout(timeout)
    if isinstance(minimize, bool) or not isinstance(minimize, int):
        raise TypeError(f"minimize must be a number of executions, got {type(minimize).__name__}")
    if minimize < 0:
        raise ValueError(f"minimize must not be negative, got {minimize!r}")

    def decorator(f: Callable[P, R]) -> Callable[P, R]:
        """Record the function and return a metadata-preserving wrapper.

        Args:
            f: The function to register.

        Returns:
            Callable[P, R]: A wrapper calling ``f`` unchanged, with the same
            signature.
        """
        file = str(Path(inspect.getfile(f)).resolve())
        _registry[(file, f.__qualname__)] = TargetFunc(f, file, f.__qualname__, iterations, seeds, limit, seconds, check_return, explicit, minimize)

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
