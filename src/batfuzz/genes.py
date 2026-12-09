"""Genes - the smallest units of the genetic algorithm.

Every gene wraps a single Python value that is passed as an argument
to a fuzzed function. A gene knows how to create a random value of its
type and how to mutate an existing value into a nearby one. Mutations
are biased towards values that commonly trigger bugs, such as integer
overflow boundaries, ``nan``/``inf`` floats, control or unusual unicode
characters, and malformed byte sequences. A gene can also propose simpler
versions of its value, which are used to minimize inputs that triggered a
finding.

Concrete genes register themselves for their ``py_type``, so the gene
for a type hint can be found with ``Gene.for_type(int)``. Users can add
support for their own data types by subclassing ``Gene`` and setting
``py_type``. Unions of supported types, such as ``int | str`` or
``bytes | None``, and ``type`` aliases of them are supported without
registration: ``Gene.for_type`` builds a ``UnionGene`` combining the genes
of all members.
"""

from collections.abc import Callable, Iterator
from typing import Any, ClassVar, Self, TypeAliasType
from abc import ABC, abstractmethod
from dataclasses import dataclass
from random import Random
from types import NoneType, UnionType
import functools
import struct
import math
import sys

MAX_LEN = 4096
"""Upper bound for the length of generated strings, bytes and byte arrays."""


@dataclass(frozen=True)
class Gene[T](ABC):
    """Base class of all genes.

    A gene is an immutable wrapper around a single value of type ``T``.
    Subclasses that define ``py_type`` are automatically registered as the
    gene responsible for generating values of that type.

    Attributes:
        value: The wrapped Python value passed to the fuzzed function.
        py_type: The Python type this gene generates values for.
    """
    value: T
    py_type: ClassVar[type]
    _by_type: ClassVar[dict[type, type[Gene[Any]]]] = {}

    def __init_subclass__(cls, **kwargs: Any) -> None:
        """Register the subclass for its ``py_type``.

        Subclasses without their own ``py_type`` (for example intermediate
        abstract classes) are not registered. A later subclass with the same
        ``py_type`` replaces the earlier one, which lets users override the
        built-in genes.

        Args:
            **kwargs: Keyword arguments forwarded to ``super().__init_subclass__``.
        """
        super().__init_subclass__(**kwargs)
        if "py_type" in cls.__dict__:
            Gene._by_type[cls.py_type] = cls

    @classmethod
    def for_type(cls, tp: Any) -> type[Gene[Any]]:
        """Return the gene class generating values for a type hint.

        A ``type`` alias (``type Number = int | float``) is resolved to its
        value and ``None`` is treated as ``NoneType``. A union such as
        ``int | str`` or ``Optional[bytes]`` gives a ``UnionGene`` subclass
        built from the genes of its members, see ``UnionGene.of``. Any other
        hint must be a type with a registered gene. The lookup happens every
        time, so a gene registered later is used by unions built afterwards.

        Args:
            tp: The type hint, for example ``int`` or ``int | str``.

        Returns:
            type[Gene[Any]]: The gene class that generates values of ``tp``.

        Raises:
            KeyError: If no gene is registered for ``tp`` or for a member of
                the union.
        """
        while isinstance(tp, TypeAliasType):
            tp = tp.__value__
        if tp is None:
            tp = NoneType
        if isinstance(tp, UnionType):
            return UnionGene.of(tuple(cls.for_type(member) for member in tp.__args__))
        return cls._by_type[tp]

    @classmethod
    def from_value(cls, value: Any) -> Self:
        """Wrap a user provided value, such as a seed, in a gene.

        The default implementation stores the value as it is. Genes whose
        stored data differs from the plain value, such as ``UnionGene``,
        override this method.

        Args:
            value: The argument value.

        Returns:
            Self: A gene holding ``value``.
        """
        return cls(value)

    @classmethod
    @abstractmethod
    def random(cls, rng: Random) -> Self:
        """Create a gene with a random value.

        Args:
            rng: Random number generator used as the only source of randomness.

        Returns:
            Self: A new gene with a randomly generated value.
        """
        ...

    @abstractmethod
    def mutate(self, rng: Random) -> Self:
        """Create a mutated copy of this gene.

        The original gene is left unchanged.

        Args:
            rng: Random number generator used as the only source of randomness.

        Returns:
            Self: A new gene with a value derived from the current one.
        """
        ...

    def crossover(self, other: Self, rng: Random) -> Self:
        """Combine this gene with a gene of the same type from another parent.

        The default implementation picks one of the two parents with equal
        probability. Genes whose values can be meaningfully combined, such
        as strings or bytes, override this method.

        Args:
            other: The gene of the other parent.
            rng: Random number generator.

        Returns:
            Self: The gene inherited by the child.
        """
        return self if rng.random() < 0.5 else other

    def shrink(self) -> Iterator[Self]:
        """Propose simpler versions of this gene, used to minimize inputs.

        Every proposed gene must hold a value that is simpler than the
        current one (for example closer to zero or shorter), so that
        repeatedly accepting proposals ends with the simplest value that
        still triggers the finding. The most aggressive simplifications
        should come first. The default implementation proposes nothing,
        which keeps the value unchanged, so custom genes do not have to
        override it.

        Returns:
            Iterator[Self]: Simpler genes, most aggressive first.
        """
        return iter(())


_INT_EDGES: tuple[int, ...] = (
    0, 1, -1, 2, -2,
    2**7 - 1, -(2**7), 2**8 - 1, 2**8,
    2**15 - 1, -(2**15), 2**16 - 1, 2**16,
    2**31 - 1, -(2**31), 2**32 - 1, 2**32,
    2**63 - 1, -(2**63), 2**64 - 1, 2**64,
)
"""Integer boundaries of common fixed-width signed and unsigned types."""

_FLOAT_EDGES: tuple[float, ...] = (
    0.0, -0.0, 1.0, -1.0, 0.5, -0.5,
    math.inf, -math.inf, math.nan,
    sys.float_info.max, -sys.float_info.max,
    sys.float_info.min, 5e-324, sys.float_info.epsilon,
    2.0**53, -(2.0**53),
    1e-7, 1e16,
)
"""Special floats: signed zeros, infinities, ``nan``, the largest value,
the smallest normal and subnormal values, machine epsilon and the end of
the range where every integer is exactly representable."""

_SPECIAL_CHARS = (
    "\x00\t\n\r\x0b\x0c\x1b\x7f"
    "\\'\"`%{}[]<>&|;$#/"
    "\u00a0\u200b\u200d\u202e\ufeff\ufffd"
)
"""Control characters, characters meaningful to shells, formats and markup,
and invisible or direction-changing unicode characters."""

_INTERESTING_STRINGS: tuple[str, ...] = (
    "", " ", "0", "-1", "1e309", "NaN", "None", "null", "true", "False",
    "%s%n%x", "{0}", "{}", "${x}", "../../../../../", "C:\\", "'; --", "<script>",
    "#", "!", "\\\\", "\v", "\0", "\t", "\b", "t", "\"", "\'"
    "\r\n", "\x00", "\u202e", "\ud800", "🦇", "e\u0301", "ǅ", "ß", "İ",
    "Å", "Ļ", "X̄", "®", "↑", "Bạ̷̡̫̲̥̄̏̅̉̿̒ͨ͘͢͠͡t͎̐̈̔͘̚͜F̶̸̷̷̡͍̗͇̻̫̫̗̺̭̥͙̙͊ͪ̐̈̇͆̐͆̊͋̓̚͜͜͟͝û̧̡̧̠̪͔͌ͮ_̴͎̗̦̙͈̲͍̮̯̦̙͍̞͗ͤͥ̄̀̎͊ͯͫ͋̀͂ͥ͋ͫ̇͌͂̕͞z̷̜̰̐̓͐z͙̀̃ͧ̾ͩ͐͜͝_"
)
"""Strings that often break parsing, formatting, paths, injection filters
or unicode handling."""

_INTERESTING_BYTES: tuple[int, ...] = (
    0x00, 0x01, 0x0A, 0x0D, 0x20, 0x25, 0x7F, 0x80, 0xC0, 0xFE, 0xFF,
)
"""Byte values at sign, ASCII and UTF-8 boundaries, plus separators."""

_INTERESTING_BYTE_CHUNKS: tuple[bytes, ...] = (
    b"\x00\x00\x00\x00",
    b"\xff\xff\xff\xff",
    b"\xef\xbb\xbf",
    b"\xff\xfe",
    b"\xc0\x80",
    b"\xed\xa0\x80",
    b"\xf4\x90\x80\x80",
    b"%s%n",
)
"""Byte sequences: all-zero and all-one words, UTF-8 and UTF-16 byte order
marks, invalid UTF-8 (overlong NUL, encoded surrogate, code point above
U+10FFFF) and a format string."""


def _random_len(rng: Random) -> int:
    """Return a random length biased towards short values.

    70% of lengths are in ``[0, 16]``, 25% in ``[0, 256]`` and the remaining
    5% in ``[0, MAX_LEN]``, so most inputs stay cheap while long inputs are
    still occasionally tried.

    Args:
        rng: Random number generator.

    Returns:
        int: A length between ``0`` and ``MAX_LEN`` inclusive.
    """
    roll = rng.random()
    if roll < 0.7:
        return rng.randint(0, 16)
    if roll < 0.95:
        return rng.randint(0, 256)
    return rng.randint(0, MAX_LEN)


def _random_byte(rng: Random) -> int:
    """Return a random byte value.

    With 30% probability the value is taken from ``_INTERESTING_BYTES``,
    otherwise it is uniform in ``[0, 255]``.

    Args:
        rng: Random number generator.

    Returns:
        int: A byte value between ``0`` and ``255``.
    """
    if rng.random() < 0.3:
        return rng.choice(_INTERESTING_BYTES)
    return rng.randrange(256)


def _shrink_int(value: int) -> Iterator[int]:
    """Propose integers closer to zero than ``value``.

    Proposes ``0``, then the absolute value of a negative number, then
    values moved towards zero by half the distance, a quarter of it and so
    on down to one. Together with greedy acceptance this behaves like a
    binary search for the smallest value that still triggers a finding.

    Args:
        value: The integer to simplify.

    Yields:
        int: Simpler integers, most aggressive first.
    """
    if value == 0:
        return
    yield 0
    if value < 0:
        yield -value
    sign = 1 if value > 0 else -1
    step = abs(value) // 2
    while step:
        yield value - sign * step
        step //= 2


def _shrink_float(value: float) -> Iterator[float]:
    """Propose floats simpler than ``value``.

    Proposes ``0.0``, then the absolute value of a negative number, then the
    value without its fractional part, then the value rounded to fewer
    decimal places. Integral values that are exactly representable are
    moved towards zero like integers in ``_shrink_int``. ``-0.0`` is
    simplified to ``0.0``; ``nan`` and the infinities only to ``0.0``.

    Args:
        value: The float to simplify.

    Yields:
        float: Simpler floats, most aggressive first.
    """
    if value == 0.0:
        if math.copysign(1.0, value) < 0:
            yield 0.0
        return
    yield 0.0
    if not math.isfinite(value):
        return
    if value < 0:
        yield -value
    whole = math.trunc(value)
    if whole != value:
        yield float(whole)
        for digits in range(1, 16):
            rounded = round(value, digits)
            if rounded != value:
                yield rounded
    elif abs(whole) <= 2**53:
        for smaller in _shrink_int(whole):
            if smaller not in (0, -whole):
                yield float(smaller)


def _shrink_seq[S: (str, bytes, bytearray)](value: S, simplest: S) -> Iterator[S]:
    """Propose shorter or simpler versions of a sequence.

    Proposes the empty sequence, then the sequence with one chunk removed,
    starting with halves and halving the chunk size down to single items.
    Finally every item that differs from ``simplest`` is replaced by it.
    The type of ``value`` is preserved.

    Args:
        value: The string, bytes or byte array to simplify.
        simplest: A single item considered the simplest one, such as ``"a"``.

    Yields:
        S: Simpler sequences, most aggressive first.
    """
    size = len(value)
    if not size:
        return
    yield value[:0]
    chunk = size // 2
    while chunk:
        for start in range(0, size, chunk):
            yield value[:start] + value[start + chunk:]
        chunk //= 2
    for index in range(size):
        if value[index:index + 1] != simplest:
            yield value[:index] + simplest + value[index + 1:]


def _mutate_seq[E](items: list[E], rng: Random, new_item: Callable[[], E]) -> list[E]:
    """Apply one random structural mutation to a copy of a sequence.

    An empty sequence always gets one new element. Otherwise one of these
    operations is chosen with equal probability: insert a new element,
    delete an element, replace an element, duplicate a chunk in place, swap
    two elements, or truncate the sequence at a random position.

    Args:
        items: Elements of the sequence to mutate. The list is not modified.
        rng: Random number generator.
        new_item: Factory returning a fresh random element.

    Returns:
        list[E]: The mutated copy, at most ``MAX_LEN`` elements long.
    """
    items = list(items)
    if not items:
        return [new_item()]
    i = rng.randrange(len(items))
    match rng.randrange(6):
        case 0:
            items.insert(rng.randint(0, len(items)), new_item())
        case 1:
            del items[i]
        case 2:
            items[i] = new_item()
        case 3:
            j = rng.randint(i + 1, len(items))
            items[i:i] = items[i:j]
        case 4:
            j = rng.randrange(len(items))
            items[i], items[j] = items[j], items[i]
        case _:
            del items[i:]
    return items[:MAX_LEN]


def _mutate_bytes(data: bytes | bytearray, rng: Random) -> bytearray:
    """Apply one random byte-level mutation to a copy of the data.

    With 25% probability (non-empty data only) a single bit is flipped.
    With 15% probability one of ``_INTERESTING_BYTE_CHUNKS`` is spliced in
    at a random position. Otherwise a structural mutation from
    ``_mutate_seq`` is applied.

    Args:
        data: The bytes to mutate. The object is not modified.
        rng: Random number generator.

    Returns:
        bytearray: The mutated copy, at most ``MAX_LEN`` bytes long.
    """
    buf = bytearray(data)
    roll = rng.random()
    if buf and roll < 0.25:
        i = rng.randrange(len(buf))
        buf[i] ^= 1 << rng.randrange(8)
        return buf
    if roll < 0.4:
        i = rng.randint(0, len(buf))
        buf[i:i] = rng.choice(_INTERESTING_BYTE_CHUNKS)
        return buf[:MAX_LEN]
    return bytearray(_mutate_seq(list(buf), rng, lambda: _random_byte(rng)))


def _splice[S: (str, bytes, bytearray)](a: S, b: S, rng: Random) -> S:
    """Join a random prefix of one sequence with a random suffix of another.

    Cut points are chosen independently in both sequences, so the child can
    be shorter or longer than either parent.

    Args:
        a: The sequence providing the prefix.
        b: The sequence providing the suffix, of the same type as ``a``.
        rng: Random number generator.

    Returns:
        S: ``a[:i] + b[j:]``, at most ``MAX_LEN`` elements long.
    """
    i = rng.randint(0, len(a))
    j = rng.randint(0, len(b))
    return (a[:i] + b[j:])[:MAX_LEN]


def _float_bitflip(value: float, rng: Random) -> float:
    """Flip one random bit of the IEEE 754 double representation of a float.

    Depending on the bit, this changes the sign, the exponent or the
    mantissa, and can turn ordinary values into ``inf``, ``nan`` or
    subnormal numbers.

    Args:
        value: The float to mutate.
        rng: Random number generator.

    Returns:
        float: The float with one bit of its binary form flipped.
    """
    (bits,) = struct.unpack("<Q", struct.pack("<d", value))
    bits ^= 1 << rng.randrange(64)
    (flipped,) = struct.unpack("<d", struct.pack("<Q", bits))
    return flipped


@dataclass(frozen=True)
class IntGene(Gene[int]):
    """Gene for ``int`` values, biased towards fixed-width overflow boundaries.

    Attributes:
        MAX_BITS: Values whose bit length exceeds this limit are replaced by
            a boundary value, so repeated shifts cannot grow them forever.
    """
    py_type = int
    MAX_BITS: ClassVar[int] = 256

    @classmethod
    def random(cls, rng: Random) -> Self:
        """Create a gene with a random integer.

        With 20% probability the value is one of ``_INT_EDGES``, with 40% it
        is a small integer in ``[-128, 128]``, and otherwise it is a random
        integer of up to 128 bits with a random sign.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with a random integer.
        """
        roll = rng.random()
        if roll < 0.2:
            return cls(rng.choice(_INT_EDGES))
        if roll < 0.6:
            return cls(rng.randint(-128, 128))
        value = rng.getrandbits(rng.randint(1, 128))
        return cls(-value if rng.random() < 0.5 else value)

    def mutate(self, rng: Random) -> Self:
        """Create a gene with a mutated integer.

        One operation is chosen with equal probability: add a value in
        ``[-16, 16]``, flip one of the lowest 64 bits, negate, replace with a
        boundary value, add a boundary value (to step over it), shift left by
        1-8 bits, or shift right by 1-8 bits. A result larger than
        ``MAX_BITS`` bits is replaced by a boundary value.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with the mutated integer.
        """
        v = self.value
        match rng.randrange(7):
            case 0:
                v += rng.randint(-16, 16)
            case 1:
                v ^= 1 << rng.randrange(64)
            case 2:
                v = -v
            case 3:
                v = rng.choice(_INT_EDGES)
            case 4:
                v += rng.choice(_INT_EDGES)
            case 5:
                v <<= rng.randint(1, 8)
            case _:
                v >>= rng.randint(1, 8)
        if v.bit_length() > self.MAX_BITS:
            v = rng.choice(_INT_EDGES)
        return type(self)(v)

    def shrink(self) -> Iterator[Self]:
        """Propose integers closer to zero, see ``_shrink_int``.

        Returns:
            Iterator[Self]: Genes with simpler integers.
        """
        return (type(self)(v) for v in _shrink_int(self.value))


@dataclass(frozen=True)
class FloatGene(Gene[float]):
    """Gene for ``float`` values, including ``nan``, ``inf``, ``-0.0`` and subnormals."""
    py_type = float

    @classmethod
    def random(cls, rng: Random) -> Self:
        """Create a gene with a random float.

        With 15% probability the value is one of ``_FLOAT_EDGES``, with 35%
        it is uniform in ``[-1000, 1000]``, with 35% it is spread over the
        whole exponent range (``10**-307`` to ``10**307``), and otherwise it
        is built from 8 random bytes, which may give ``nan`` or ``inf``.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with a random float.
        """
        roll = rng.random()
        if roll < 0.15:
            return cls(rng.choice(_FLOAT_EDGES))
        if roll < 0.5:
            return cls(rng.uniform(-1000.0, 1000.0))
        if roll < 0.85:
            return cls(rng.uniform(-1.0, 1.0) * 10.0 ** rng.randint(-307, 307))
        (raw,) = struct.unpack("<d", rng.randbytes(8))
        return cls(raw)

    def mutate(self, rng: Random) -> Self:
        """Create a gene with a mutated float.

        One operation is chosen with equal probability: flip one bit of the
        binary form, add Gaussian noise scaled to the value's magnitude,
        multiply by ``-1``, ``2``, ``0.5``, ``10`` or ``0.1``, replace with a
        special value, move to the next representable float up or down, or
        drop the fractional part (non-finite values are replaced by a special
        value instead).

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with the mutated float.
        """
        v = self.value
        match rng.randrange(6):
            case 0:
                v = _float_bitflip(v, rng)
            case 1:
                v += rng.gauss(0.0, 1.0) * max(abs(v), 1.0)
            case 2:
                v *= rng.choice((-1.0, 2.0, 0.5, 10.0, 0.1))
            case 3:
                v = rng.choice(_FLOAT_EDGES)
            case 4:
                v = math.nextafter(v, rng.choice((math.inf, -math.inf)))
            case _:
                v = float(math.trunc(v)) if math.isfinite(v) else rng.choice(_FLOAT_EDGES)
        return type(self)(v)

    def shrink(self) -> Iterator[Self]:
        """Propose simpler floats, see ``_shrink_float``.

        Returns:
            Iterator[Self]: Genes with simpler floats.
        """
        return (type(self)(v) for v in _shrink_float(self.value))


@dataclass(frozen=True)
class ComplexGene(Gene[complex]):
    """Gene for ``complex`` (imaginary) numbers.

    Each part is generated and mutated with the same strategy as ``FloatGene``.
    """
    py_type = complex

    @classmethod
    def random(cls, rng: Random) -> Self:
        """Create a gene with a random complex number.

        With 20% probability the number is purely imaginary, with 10% both
        parts are special float values, and otherwise both parts are random
        floats generated by ``FloatGene.random``.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with a random complex number.
        """
        roll = rng.random()
        if roll < 0.2:
            return cls(complex(0.0, FloatGene.random(rng).value))
        if roll < 0.3:
            return cls(complex(rng.choice(_FLOAT_EDGES), rng.choice(_FLOAT_EDGES)))
        return cls(complex(FloatGene.random(rng).value, FloatGene.random(rng).value))

    def mutate(self, rng: Random) -> Self:
        """Create a gene with a mutated complex number.

        One operation is chosen with equal probability: mutate the real part,
        mutate the imaginary part (both using ``FloatGene.mutate``), take the
        conjugate, swap the real and imaginary parts, multiply by ``1j``, or
        set one randomly chosen part to zero.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with the mutated complex number.
        """
        re, im = self.value.real, self.value.imag
        match rng.randrange(6):
            case 0:
                re = FloatGene(re).mutate(rng).value
            case 1:
                im = FloatGene(im).mutate(rng).value
            case 2:
                im = -im
            case 3:
                re, im = im, re
            case 4:
                re, im = -im, re
            case _:
                if rng.random() < 0.5:
                    re = 0.0
                else:
                    im = 0.0
        return type(self)(complex(re, im))

    def shrink(self) -> Iterator[Self]:
        """Propose simpler complex numbers.

        Proposes ``0j``, then each part alone with the other one set to
        zero, then the real and the imaginary part simplified separately
        with ``_shrink_float``.

        Returns:
            Iterator[Self]: Genes with simpler complex numbers.
        """
        re, im = self.value.real, self.value.imag
        candidates: list[Iterator[complex]] = [
            iter([0j] if self.value != 0 else []),
            iter([complex(re, 0.0), complex(0.0, im)] if re and im else []),
            (complex(r, im) for r in _shrink_float(re)),
            (complex(re, i) for i in _shrink_float(im)),
        ]
        return (type(self)(v) for part in candidates for v in part)


@dataclass(frozen=True)
class BoolGene(Gene[bool]):
    """Gene for ``bool`` values - a random 0 or 1."""
    py_type = bool

    @classmethod
    def random(cls, rng: Random) -> Self:
        """Create a gene with a random boolean.

        The value is a single random bit, so ``True`` and ``False`` are
        equally likely.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with ``True`` or ``False``.
        """
        return cls(bool(rng.getrandbits(1)))

    def mutate(self, rng: Random) -> Self:
        """Create a gene with the opposite boolean value.

        Args:
            rng: Random number generator. Unused, kept for a common interface.

        Returns:
            Self: A new gene with the negated value.
        """
        return type(self)(not self.value)

    def shrink(self) -> Iterator[Self]:
        """Propose ``False`` in place of ``True``.

        Returns:
            Iterator[Self]: A gene with ``False``, or nothing if the value
            already is ``False``.
        """
        return iter([type(self)(False)] if self.value else [])


@dataclass(frozen=True)
class StrGene(Gene[str]):
    """Gene for ``str`` values mixing ASCII, control characters and unicode."""
    py_type = str

    @staticmethod
    def _random_char(rng: Random) -> str:
        """Return a single random character from a mix of character ranges.

        The character is printable ASCII with 60% probability, an ASCII
        control character with 10%, one of ``_SPECIAL_CHARS`` with 10%, a
        Basic Multilingual Plane character (lone surrogates included) with
        15% and a character from the astral planes with 5%.

        Args:
            rng: Random number generator.

        Returns:
            str: A string of length one.
        """
        roll = rng.random()
        if roll < 0.6:
            return chr(rng.randint(0x20, 0x7E))
        if roll < 0.7:
            return chr(rng.randint(0x00, 0x1F))
        if roll < 0.8:
            return rng.choice(_SPECIAL_CHARS)
        if roll < 0.95:
            return chr(rng.randint(0x80, 0xFFFF))
        return chr(rng.randint(0x10000, 0x10FFFF))

    @classmethod
    def random(cls, rng: Random) -> Self:
        """Create a gene with a random string.

        With 15% probability the string is one of ``_INTERESTING_STRINGS``.
        Otherwise its length comes from ``_random_len`` and each character
        from ``_random_char``.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with a random string.
        """
        if rng.random() < 0.15:
            return cls(rng.choice(_INTERESTING_STRINGS))
        return cls("".join(cls._random_char(rng) for _ in range(_random_len(rng))))

    def mutate(self, rng: Random) -> Self:
        """Create a gene with a mutated string.

        With 15% probability one of ``_INTERESTING_STRINGS`` is inserted at a
        random position. Otherwise a structural mutation from ``_mutate_seq``
        is applied to the characters, with new characters coming from
        ``_random_char``.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with the mutated string, at most ``MAX_LEN``
            characters long.
        """
        if rng.random() < 0.15:
            i = rng.randint(0, len(self.value))
            token = rng.choice(_INTERESTING_STRINGS)
            return type(self)((self.value[:i] + token + self.value[i:])[:MAX_LEN])
        chars = _mutate_seq(list(self.value), rng, lambda: self._random_char(rng))
        return type(self)("".join(chars))

    def crossover(self, other: Self, rng: Random) -> Self:
        """Create a child string by splicing both parents with ``_splice``.

        Args:
            other: The gene of the other parent.
            rng: Random number generator.

        Returns:
            Self: A new gene with a prefix of this string and a suffix of the
            other one.
        """
        return type(self)(_splice(self.value, other.value, rng))

    def shrink(self) -> Iterator[Self]:
        """Propose shorter strings or ones with more ``"a"`` characters, see ``_shrink_seq``.

        Returns:
            Iterator[Self]: Genes with simpler strings.
        """
        return (type(self)(v) for v in _shrink_seq(self.value, "a"))


@dataclass(frozen=True)
class BytesGene(Gene[bytes]):
    """Gene for immutable ``bytes``, including malformed UTF-8 sequences."""
    py_type = bytes

    @classmethod
    def random(cls, rng: Random) -> Self:
        """Create a gene with random bytes.

        The length comes from ``_random_len`` and each byte from
        ``_random_byte``.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with random ``bytes``.
        """
        return cls(bytes(_random_byte(rng) for _ in range(_random_len(rng))))

    def mutate(self, rng: Random) -> Self:
        """Create a gene with bytes mutated by ``_mutate_bytes``.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with the mutated ``bytes``.
        """
        return type(self)(bytes(_mutate_bytes(self.value, rng)))

    def crossover(self, other: Self, rng: Random) -> Self:
        """Create child bytes by splicing both parents with ``_splice``.

        Args:
            other: The gene of the other parent.
            rng: Random number generator.

        Returns:
            Self: A new gene with a prefix of these bytes and a suffix of the
            other ones.
        """
        return type(self)(_splice(self.value, other.value, rng))

    def shrink(self) -> Iterator[Self]:
        """Propose shorter bytes or ones with more zero bytes, see ``_shrink_seq``.

        Returns:
            Iterator[Self]: Genes with simpler bytes.
        """
        return (type(self)(v) for v in _shrink_seq(self.value, b"\x00"))


@dataclass(frozen=True)
class ByteArrayGene(Gene[bytearray]):
    """Gene for mutable ``bytearray`` values.

    Every mutation returns a gene with a fresh copy, so a target function
    that modifies its argument in place cannot corrupt other genes. Note
    that ``bytearray`` is unhashable, so this gene cannot be hashed.
    """
    py_type = bytearray

    @classmethod
    def random(cls, rng: Random) -> Self:
        """Create a gene with a random byte array.

        Uses the same generation strategy as ``BytesGene.random``.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with a random ``bytearray``.
        """
        return cls(bytearray(BytesGene.random(rng).value))

    def mutate(self, rng: Random) -> Self:
        """Create a gene with a byte array mutated by ``_mutate_bytes``.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with a mutated copy of the ``bytearray``.
        """
        return type(self)(_mutate_bytes(self.value, rng))

    def crossover(self, other: Self, rng: Random) -> Self:
        """Create a child byte array by splicing both parents with ``_splice``.

        Args:
            other: The gene of the other parent.
            rng: Random number generator.

        Returns:
            Self: A new gene with a new ``bytearray`` made of a prefix of this
            array and a suffix of the other one.
        """
        return type(self)(_splice(self.value, other.value, rng))

    def shrink(self) -> Iterator[Self]:
        """Propose shorter byte arrays or ones with more zero bytes, see ``_shrink_seq``.

        Returns:
            Iterator[Self]: Genes with simpler byte arrays.
        """
        return (type(self)(v) for v in _shrink_seq(self.value, bytearray(1)))


@dataclass(frozen=True)
class NoneGene(Gene[None]):
    """Gene for ``None``, used mainly as the ``None`` member of ``X | None``."""
    py_type = NoneType

    @classmethod
    def random(cls, rng: Random) -> Self:
        """Create a gene holding ``None``.

        Args:
            rng: Random number generator, unused.

        Returns:
            Self: A gene with ``None``.
        """
        return cls(None)

    def mutate(self, rng: Random) -> Self:
        """Return the gene itself, because ``None`` has no other value.

        Args:
            rng: Random number generator, unused.

        Returns:
            Self: This gene.
        """
        return self


@dataclass(frozen=True)
class UnionGene(Gene[Any]):
    """Gene for a union of types, such as ``int | str``.

    Every gene holds a value of exactly one member of the union, together
    with the gene of that member, so the member type is part of the input
    and evolves with it. Individuals of one population can therefore hold
    different member types at the same time, and selection keeps the types
    that reach new code or trigger new problems. A concrete union gene is a
    subclass created by ``UnionGene.of`` with ``options`` set. It has no
    ``py_type`` and is never registered.

    Attributes:
        value: The value of the chosen member, passed to the fuzzed function.
        inner: The gene of the chosen member, which generates ``value``.
        options: Gene classes of the union members, in the order of the hint.
    """
    inner: Gene[Any]
    options: ClassVar[tuple[type[Gene[Any]], ...]] = ()

    SWITCH_RATE: ClassVar[float] = 0.1
    """Probability that a mutation replaces the value by a random value of another member."""

    @classmethod
    def of(cls, options: tuple[type[Gene[Any]], ...]) -> type[Gene[Any]]:
        """Return the gene class for a union of the given member genes.

        Nested unions are flattened and duplicate members removed, keeping the
        first occurrence. A union of a single gene gives that gene itself.
        Classes are cached, so the same members always give the same class.

        Args:
            options: Gene classes of the union members.

        Returns:
            type[Gene[Any]]: A ``UnionGene`` subclass with ``options`` set,
            or the only member gene.
        """
        flat: list[type[Gene[Any]]] = []
        for option in options:
            for member in option.options if issubclass(option, UnionGene) else (option,):
                if member not in flat:
                    flat.append(member)
        if len(flat) == 1:
            return flat[0]
        return _union_class(tuple(flat))

    @classmethod
    def wrap(cls, inner: Gene[Any]) -> Self:
        """Create a union gene holding the value of a member gene.

        Args:
            inner: A gene of one of the ``options``.

        Returns:
            Self: A union gene with ``inner`` and its value.
        """
        return cls(inner.value, inner)

    @classmethod
    def random(cls, rng: Random) -> Self:
        """Create a gene with a random value of a uniformly chosen member.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with a random value of a random member type.
        """
        return cls.wrap(rng.choice(cls.options).random(rng))

    @classmethod
    def from_value(cls, value: Any) -> Self:
        """Wrap a user provided value in the gene of its member type.

        The member whose ``py_type`` is exactly the type of ``value`` is
        preferred, otherwise the first member the value is an instance of
        is used, so ``True`` is stored as ``bool`` in ``int | bool``.

        Args:
            value: The argument value.

        Returns:
            Self: A union gene holding ``value``.

        Raises:
            ValueError: If ``value`` is not an instance of any member type.
        """
        for exact in (True, False):
            for option in cls.options:
                tp = getattr(option, "py_type", None)
                if tp is None:
                    continue
                if (type(value) is tp) if exact else isinstance(value, tp):
                    return cls.wrap(option.from_value(value))
        raise ValueError(f"{value!r} does not match any type of {cls.__name__}")

    def mutate(self, rng: Random) -> Self:
        """Create a gene with a mutated value.

        With probability ``SWITCH_RATE`` the value is replaced by a random
        value of a different, uniformly chosen member. Otherwise the value is
        mutated by the gene of its current member.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with the mutated value.
        """
        if rng.random() < self.SWITCH_RATE:
            others = [option for option in self.options if option is not type(self.inner)]
            return self.wrap(rng.choice(others).random(rng))
        return self.wrap(self.inner.mutate(rng))

    def crossover(self, other: Self, rng: Random) -> Self:
        """Combine with the gene of another parent.

        When both parents hold the same member type, their values are
        combined by that member's ``crossover``, so strings are still
        spliced. Otherwise one of the parents is picked with equal
        probability.

        Args:
            other: The gene of the other parent.
            rng: Random number generator.

        Returns:
            Self: The gene inherited by the child.
        """
        if type(self.inner) is type(other.inner):
            return self.wrap(self.inner.crossover(other.inner, rng))
        return self if rng.random() < 0.5 else other

    def shrink(self) -> Iterator[Self]:
        """Propose the simpler values of the current member, see ``Gene.shrink``.

        The member type is kept, so a finding that depends on the type is
        never lost.

        Returns:
            Iterator[Self]: Genes with simpler values of the same member type.
        """
        return (self.wrap(candidate) for candidate in self.inner.shrink())


def _describe_gene(gene: type[Gene[Any]]) -> str:
    """Return the name of the type a gene generates, for union class names.

    Args:
        gene: A member gene class.

    Returns:
        str: The name of ``py_type`` (``"None"`` for ``NoneType``), or the
        name of the gene class when it has no ``py_type``.
    """
    tp = getattr(gene, "py_type", None)
    if tp is None:
        return gene.__name__
    return "None" if tp is NoneType else tp.__qualname__


@functools.cache
def _union_class(options: tuple[type[Gene[Any]], ...]) -> type[UnionGene]:
    """Create the ``UnionGene`` subclass for flattened, distinct member genes.

    Args:
        options: Gene classes of the union members, at least two.

    Returns:
        type[UnionGene]: A subclass of ``UnionGene`` with ``options`` set,
        named after the union, for example ``UnionGene[int | str]``.
    """
    name = f"UnionGene[{' | '.join(_describe_gene(option) for option in options)}]"
    return type(UnionGene)(name, (UnionGene,), {"options": options, "__module__": __name__, "__qualname__": name})
