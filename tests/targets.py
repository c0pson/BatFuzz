"""Fuzzing targets with known behaviour, used by the in-process tests.

Every target either can never fail or fails in a way that is guaranteed for
the inputs BatFuzz generates, so the tests can state exactly what must be
found. They live outside the test modules, so pytest does not rewrite their
bytecode and coverage is measured on plain code.
"""

from dataclasses import dataclass
from random import Random
from typing import Self
import sys
import warnings

from batfuzz import Gene, fuzz

MAGIC = "batfuzz-magic-seed-7f3a"
"""A string random generation practically cannot produce, reachable only from a seed."""


@fuzz(iterations=300)
def never_fails(x: int, text: str, flag: bool) -> int:
    """Return a value of the declared type for every input.

    Args:
        x: Any integer.
        text: Any string.
        flag: Whether the length of ``text`` is added.

    Returns:
        int: ``x``, plus the length of ``text`` when ``flag`` is set.
    """
    if flag and text:
        return x + len(text)
    return x


@fuzz(iterations=200)
def always_crashes(x: int) -> None:
    """Raise the same exception at the same line for every input.

    Args:
        x: Any integer, only used in the message.

    Raises:
        RuntimeError: Always.
    """
    raise RuntimeError(f"always fails for {x}")


@fuzz(iterations=500)
def crashes_above(x: int, name: str) -> None:
    """Fail only for integers larger than 1000.

    Args:
        x: The checked integer.
        name: Unused, present so minimization has a second argument.

    Raises:
        ValueError: If ``x`` is larger than 1000.
    """
    if x > 1000:
        raise ValueError("too big")


@fuzz(iterations=500)
def needs_char(text: str) -> None:
    """Fail only for strings containing ``<``.

    Args:
        text: The checked string.

    Raises:
        KeyError: If ``text`` contains ``<``.
    """
    if "<" in text:
        raise KeyError(text)


@fuzz(iterations=500)
def two_bugs(x: int) -> None:
    """Fail with two different exceptions at two different lines.

    Args:
        x: The checked integer.

    Raises:
        ValueError: If ``x`` is negative.
        OverflowError: If ``x`` is positive.
    """
    if x < 0:
        raise ValueError("negative")
    if x > 0:
        raise OverflowError("positive")


@fuzz(iterations=300)
def warns(data: bytes) -> None:
    """Emit a warning, without failing, for inputs longer than three bytes.

    Args:
        data: The checked bytes.
    """
    if len(data) > 3:
        warnings.warn("long input", UserWarning)


@fuzz(iterations=100)
def wrong_return(x: int) -> int:
    """Return a string although the return type hint is ``int``.

    Args:
        x: Any integer.

    Returns:
        int: Declared as ``int``, but actually the ``str`` of ``x``.
    """
    return str(x)


@fuzz(iterations=100, check_return=False)
def wrong_return_unchecked(x: int) -> int:
    """Return a string like ``wrong_return``, with the return check disabled.

    Args:
        x: Any integer.

    Returns:
        int: Declared as ``int``, but actually the ``str`` of ``x``.
    """
    return str(x)


@fuzz(iterations=3, timeout=0.05)
def hangs(x: int) -> None:
    """Loop forever for every input.

    Args:
        x: Any integer, incremented forever.
    """
    while True:
        x += 1


@fuzz(iterations=20, mem_limit="64M")
def allocates(n: int) -> None:
    """Allocate 256 MiB, four times the memory limit, for every input.

    Args:
        n: Unused.
    """
    bytearray(256 * 1024 * 1024)


@fuzz(iterations=300, seeds=[{"text": MAGIC}])
def magic_seeded(text: str) -> None:
    """Fail only for ``MAGIC``, which is given as a seed.

    Args:
        text: The checked string.

    Raises:
        LookupError: If ``text`` is ``MAGIC``.
    """
    if text == MAGIC:
        raise LookupError("magic value reached")


@fuzz(iterations=300)
def magic_unseeded(text: str) -> None:
    """Fail only for ``MAGIC``, without any seed.

    Args:
        text: The checked string.

    Raises:
        LookupError: If ``text`` is ``MAGIC``.
    """
    if text == MAGIC:
        raise LookupError("magic value reached")


@fuzz(iterations=100, types=(int, str))
def untyped(a, b):
    """Add arguments without type hints, which fails for ``int`` and ``str``.

    Args:
        a: Fuzzed as ``int`` through the ``types`` argument.
        b: Fuzzed as ``str`` through the ``types`` argument.

    Returns:
        The sum, never reached for the given types.

    Raises:
        TypeError: Always, for an ``int`` and a ``str``.
    """
    return a + b


@fuzz(iterations=500, minimize=0)
def crashes_above_no_minimize(x: int) -> None:
    """Fail like ``crashes_above``, with minimization disabled.

    Args:
        x: The checked integer.

    Raises:
        ValueError: If ``x`` is larger than 1000.
    """
    if x > 1000:
        raise ValueError("too big")


@dataclass(frozen=True)
class Point:
    """A user-defined type that BatFuzz does not support out of the box.

    Attributes:
        x: The horizontal coordinate.
        y: The vertical coordinate.
    """
    x: int
    y: int


@dataclass(frozen=True)
class PointGene(Gene[Point]):
    """Gene for ``Point`` added by the user, without changing BatFuzz."""
    py_type = Point

    @classmethod
    def random(cls, rng: Random) -> Self:
        """Create a point with both coordinates uniform in ``[-3, 3]``.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with a random point.
        """
        return cls(Point(rng.randint(-3, 3), rng.randint(-3, 3)))

    def mutate(self, rng: Random) -> Self:
        """Move the point by one step along a randomly chosen axis.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with the moved point.
        """
        step = rng.choice((-1, 1))
        if rng.random() < 0.5:
            return type(self)(Point(self.value.x + step, self.value.y))
        return type(self)(Point(self.value.x, self.value.y + step))


@fuzz(iterations=200)
def on_diagonal(p: Point) -> None:
    """Fail for points with equal coordinates.

    Args:
        p: The checked point.

    Raises:
        ArithmeticError: If both coordinates are equal.
    """
    if p.x == p.y:
        raise ArithmeticError("point on the diagonal")


@fuzz(iterations=300)
def exits(x: int) -> None:
    """Exit the interpreter for negative inputs.

    Args:
        x: The checked integer.

    Raises:
        SystemExit: If ``x`` is negative.
    """
    if x < 0:
        sys.exit(3)


@fuzz(iterations=10)
def interrupted(x: int) -> None:
    """Behave as if the user pressed Ctrl+C.

    Args:
        x: Unused.

    Raises:
        KeyboardInterrupt: Always.
    """
    raise KeyboardInterrupt


type Key = int | str
"""A ``type`` alias of a union, fuzzed with integers and strings."""


@fuzz(iterations=300)
def lookup(key: Key, default: bytes | None) -> None:
    """Fail differently for each member type of the union parameter.

    Args:
        key: An integer or string key.
        default: Unused, present so a second, ``Optional`` union is fuzzed.

    Raises:
        KeyError: If ``key`` is a string.
        IndexError: If ``key`` is a negative integer.
    """
    if isinstance(key, str):
        raise KeyError(key)
    if key < 0:
        raise IndexError(key)


@fuzz(iterations=100, types=int | str)
def untyped_union(a):
    """Fail only for strings, fuzzed through a union given in ``types``.

    Args:
        a: An integer or string.

    Raises:
        TypeError: If ``a`` is a string.
    """
    return a + 1
