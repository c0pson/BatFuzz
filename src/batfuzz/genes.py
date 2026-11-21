"""Genes - the smallest units of the genetic algorithm.

Every gene wraps a single Python value that is passed as an argument
to a fuzzed function. A gene knows how to create a random value of its
type and how to mutate an existing value into a nearby one. Mutations
are biased towards values that commonly trigger bugs, such as integer
overflow boundaries, ``nan``/``inf`` floats, control or unusual unicode
characters, and malformed byte sequences.

Concrete genes register themselves for their ``py_type``, so the gene
for a type hint can be found with ``Gene.for_type(int)``. Users can add
support for their own data types by subclassing ``Gene`` and setting
``py_type``.
"""

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, ClassVar, Self
import math
import random
import struct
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
    def for_type(cls, tp: type) -> type[Gene[Any]]:
        """Return the gene class registered for a Python type.

        Args:
            tp: The type taken from a type hint, for example ``int``.

        Returns:
            type[Gene[Any]]: The gene class that generates values of ``tp``.

        Raises:
            KeyError: If no gene is registered for ``tp``.
        """
        return cls._by_type[tp]

    @classmethod
    @abstractmethod
    def random(cls, rng: random.Random) -> Self:
        """Create a gene with a random value.

        Args:
            rng: Random number generator used as the only source of randomness.

        Returns:
            Self: A new gene with a randomly generated value.
        """
        ...

    @abstractmethod
    def mutate(self, rng: random.Random) -> Self:
        """Create a mutated copy of this gene.

        The original gene is left unchanged.

        Args:
            rng: Random number generator used as the only source of randomness.

        Returns:
            Self: A new gene with a value derived from the current one.
        """
        ...

    def crossover(self, other: Self, rng: random.Random) -> Self:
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


def _random_len(rng: random.Random) -> int:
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


def _random_byte(rng: random.Random) -> int:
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


def _mutate_seq[E](items: list[E], rng: random.Random, new_item: Callable[[], E]) -> list[E]:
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


def _mutate_bytes(data: bytes | bytearray, rng: random.Random) -> bytearray:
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


def _splice[S: (str, bytes, bytearray)](a: S, b: S, rng: random.Random) -> S:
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


def _float_bitflip(value: float, rng: random.Random) -> float:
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
    def random(cls, rng: random.Random) -> Self:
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

    def mutate(self, rng: random.Random) -> Self:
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


@dataclass(frozen=True)
class FloatGene(Gene[float]):
    """Gene for ``float`` values, including ``nan``, ``inf``, ``-0.0`` and subnormals."""
    py_type = float

    @classmethod
    def random(cls, rng: random.Random) -> Self:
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

    def mutate(self, rng: random.Random) -> Self:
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


@dataclass(frozen=True)
class ComplexGene(Gene[complex]):
    """Gene for ``complex`` (imaginary) numbers.

    Each part is generated and mutated with the same strategy as ``FloatGene``.
    """
    py_type = complex

    @classmethod
    def random(cls, rng: random.Random) -> Self:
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

    def mutate(self, rng: random.Random) -> Self:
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


@dataclass(frozen=True)
class BoolGene(Gene[bool]):
    """Gene for ``bool`` values - a random 0 or 1."""
    py_type = bool

    @classmethod
    def random(cls, rng: random.Random) -> Self:
        """Create a gene with a random boolean.

        The value is a single random bit, so ``True`` and ``False`` are
        equally likely.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with ``True`` or ``False``.
        """
        return cls(bool(rng.getrandbits(1)))

    def mutate(self, rng: random.Random) -> Self:
        """Create a gene with the opposite boolean value.

        Args:
            rng: Random number generator. Unused, kept for a common interface.

        Returns:
            Self: A new gene with the negated value.
        """
        return type(self)(not self.value)


@dataclass(frozen=True)
class StrGene(Gene[str]):
    """Gene for ``str`` values mixing ASCII, control characters and unicode."""
    py_type = str

    @staticmethod
    def _random_char(rng: random.Random) -> str:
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
    def random(cls, rng: random.Random) -> Self:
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

    def mutate(self, rng: random.Random) -> Self:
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

    def crossover(self, other: Self, rng: random.Random) -> Self:
        """Create a child string by splicing both parents with ``_splice``.

        Args:
            other: The gene of the other parent.
            rng: Random number generator.

        Returns:
            Self: A new gene with a prefix of this string and a suffix of the
            other one.
        """
        return type(self)(_splice(self.value, other.value, rng))


@dataclass(frozen=True)
class BytesGene(Gene[bytes]):
    """Gene for immutable ``bytes``, including malformed UTF-8 sequences."""
    py_type = bytes

    @classmethod
    def random(cls, rng: random.Random) -> Self:
        """Create a gene with random bytes.

        The length comes from ``_random_len`` and each byte from
        ``_random_byte``.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with random ``bytes``.
        """
        return cls(bytes(_random_byte(rng) for _ in range(_random_len(rng))))

    def mutate(self, rng: random.Random) -> Self:
        """Create a gene with bytes mutated by ``_mutate_bytes``.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with the mutated ``bytes``.
        """
        return type(self)(bytes(_mutate_bytes(self.value, rng)))

    def crossover(self, other: Self, rng: random.Random) -> Self:
        """Create child bytes by splicing both parents with ``_splice``.

        Args:
            other: The gene of the other parent.
            rng: Random number generator.

        Returns:
            Self: A new gene with a prefix of these bytes and a suffix of the
            other ones.
        """
        return type(self)(_splice(self.value, other.value, rng))


@dataclass(frozen=True)
class ByteArrayGene(Gene[bytearray]):
    """Gene for mutable ``bytearray`` values.

    Every mutation returns a gene with a fresh copy, so a target function
    that modifies its argument in place cannot corrupt other genes. Note
    that ``bytearray`` is unhashable, so this gene cannot be hashed.
    """
    py_type = bytearray

    @classmethod
    def random(cls, rng: random.Random) -> Self:
        """Create a gene with a random byte array.

        Uses the same generation strategy as ``BytesGene.random``.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with a random ``bytearray``.
        """
        return cls(bytearray(BytesGene.random(rng).value))

    def mutate(self, rng: random.Random) -> Self:
        """Create a gene with a byte array mutated by ``_mutate_bytes``.

        Args:
            rng: Random number generator.

        Returns:
            Self: A new gene with a mutated copy of the ``bytearray``.
        """
        return type(self)(_mutate_bytes(self.value, rng))

    def crossover(self, other: Self, rng: random.Random) -> Self:
        """Create a child byte array by splicing both parents with ``_splice``.

        Args:
            other: The gene of the other parent.
            rng: Random number generator.

        Returns:
            Self: A new gene with a new ``bytearray`` made of a prefix of this
            array and a suffix of the other one.
        """
        return type(self)(_splice(self.value, other.value, rng))
