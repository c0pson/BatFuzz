"""Runtime checking of return values against return type hints.

``matches`` decides whether a value conforms to a type hint, following the
rules of static type checkers where they can be verified at runtime: unions,
literals, generic containers with their item types, type aliases, ``NewType``
and type variables. Hints that cannot be verified at runtime, such as
non-runtime protocols or ``Self``, are accepted, so the check never reports a
correct value as invalid.
"""

from collections.abc import Callable, Collection, Iterator, Mapping
from typing import Annotated, Any, Literal, Never, NewType, NoReturn, TypeAliasType, TypeVar, Union
import inspect
import reprlib
import types
import typing

_NUMERIC_TOWER: dict[type, tuple[type, ...]] = {float: (int,), complex: (int, float)}
"""Types implicitly accepted for ``float`` and ``complex`` hints (PEP 484)."""

_repr = reprlib.Repr(maxstring=60, maxother=60)
"""Shortened ``repr`` used to describe invalid values."""


def return_type_of(func: Callable[..., Any]) -> object | None:
    """Return the return type hint of a function, if it can be checked.

    Decorator wrappers are unwrapped first. A missing hint, a hint that cannot
    be resolved (for example an undefined forward reference), and coroutine
    and async generator functions, which return awaitables instead of their
    annotated type, all give ``None``. A ``-> None`` hint is returned as
    ``NoneType``, so it is still checked.

    Args:
        func: The function whose return type is checked.

    Returns:
        object | None: The return type hint, or ``None`` if returns are not
        checked.
    """
    func = inspect.unwrap(func)
    if inspect.iscoroutinefunction(func) or inspect.isasyncgenfunction(func):
        return None
    try:
        hints = typing.get_type_hints(func)
    except Exception:
        return None
    return hints.get("return")


def matches(value: object, hint: object) -> bool:
    """Check whether a value conforms to a type hint.

    Supported hints are ``Any``, ``object``, ``None``, plain classes (with the
    numeric tower, so ``int`` is accepted for ``float``), unions and
    ``Optional``, ``Literal``, ``Annotated``, ``type[...]``, ``Never`` and
    ``NoReturn``, ``NewType``, type variables (by their bound or
    constraints), ``type`` aliases, ``TypedDict`` (as a ``dict``), runtime
    checkable protocols and generic collections. Items of collections are
    checked recursively, except for iterators, which would be consumed, and
    strings and bytes. Any other hint is accepted.

    Args:
        value: The value returned by the target.
        hint: The return type hint of the target.

    Returns:
        bool: ``False`` only if the value certainly does not conform to the hint.
    """
    if hint is Any or hint is object:
        return True
    if hint is None or hint is type(None):
        return value is None
    if hint is Never or hint is NoReturn:
        return False
    if isinstance(hint, TypeAliasType):
        return matches(value, hint.__value__)
    if isinstance(hint, NewType):
        return matches(value, hint.__supertype__)
    if isinstance(hint, TypeVar):
        if hint.__bound__ is not None:
            return matches(value, hint.__bound__)
        if hint.__constraints__:
            return any(matches(value, c) for c in hint.__constraints__)
        return True
    origin = typing.get_origin(hint)
    args = typing.get_args(hint)
    if origin is Annotated:
        return matches(value, args[0])
    if origin is Union or origin is types.UnionType:
        return any(matches(value, arg) for arg in args)
    if origin is Literal:
        return any(type(value) is type(arg) and value == arg for arg in args)
    if origin is type:
        return isinstance(value, type) and _matches_class_arg(value, args)
    if isinstance(origin, type):
        return _isinstance(value, origin) and _matches_items(value, args)
    if isinstance(hint, type):
        if typing.is_typeddict(hint):
            return isinstance(value, dict)
        if getattr(hint, "_is_protocol", False) and not getattr(hint, "_is_runtime_protocol", False):
            return True
        return _isinstance(value, hint)
    return True


def _isinstance(value: object, cls: type) -> bool:
    """Check an instance, applying the numeric tower and tolerating odd classes.

    Args:
        value: The value to check.
        cls: The expected class.

    Returns:
        bool: ``True`` if ``value`` is an instance of ``cls`` or of a type
        implicitly accepted for it, or if ``isinstance`` cannot decide.
    """
    try:
        return isinstance(value, (cls, *_NUMERIC_TOWER.get(cls, ())))
    except TypeError:
        return True


def _matches_class_arg(value: type, args: tuple[object, ...]) -> bool:
    """Check a class against the argument of a ``type[...]`` hint.

    Args:
        value: The returned class.
        args: Arguments of the ``type[...]`` hint.

    Returns:
        bool: ``True`` if ``value`` is a subclass of the argument, or if the
        argument is missing, ``Any`` or not a plain class.
    """
    if not args or not isinstance(args[0], type):
        return True
    try:
        return issubclass(value, args[0])
    except TypeError:
        return True


def _matches_items(value: object, args: tuple[object, ...]) -> bool:
    """Check the items of a collection against the arguments of its hint.

    Tuples are checked element by element, or all elements against one type
    for ``tuple[X, ...]``. Mappings with two arguments are checked by keys
    and values, and other collections with one argument by their items.
    Iterators, strings and bytes are not inspected.

    Args:
        value: The returned collection, already known to be of the right class.
        args: Arguments of the generic hint, such as ``(int,)`` for
            ``list[int]``.

    Returns:
        bool: ``False`` only if some item certainly does not conform.
    """
    if not args or isinstance(value, Iterator | str | bytes | bytearray):
        return True
    if isinstance(value, tuple):
        if len(args) == 2 and args[1] is Ellipsis:
            return all(matches(item, args[0]) for item in value)
        return len(value) == len(args) and all(matches(v, a) for v, a in zip(value, args))
    if isinstance(value, Mapping) and len(args) == 2:
        return all(matches(k, args[0]) and matches(v, args[1]) for k, v in value.items())
    if isinstance(value, Collection) and len(args) == 1:
        return all(matches(item, args[0]) for item in value)
    return True


def describe_hint(hint: object) -> str:
    """Format a type hint the way it is written in source code.

    Args:
        hint: The type hint.

    Returns:
        str: For example ``"int"``, ``"None"`` or ``"list[str] | None"``.
    """
    if hint is type(None):
        return "None"
    if isinstance(hint, type) and not typing.get_args(hint):
        return hint.__qualname__
    return repr(hint).replace("typing.", "").replace("NoneType", "None")


def describe_value(value: object) -> str:
    """Describe a value by its type and a shortened ``repr``.

    Args:
        value: The value.

    Returns:
        str: For example ``"float (2.5)"``.
    """
    return f"{type(value).__qualname__} ({_repr.repr(value)})"
