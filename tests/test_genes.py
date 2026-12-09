"""Tests of genes, genomes, input minimization and size parsing."""

from collections.abc import Callable
from random import Random
from typing import Any
import math

import pytest

from batfuzz.genes import BoolGene, ByteArrayGene, BytesGene, ComplexGene, FloatGene, Gene, IntGene, NoneGene, StrGene, UnionGene
from batfuzz.genome import Genome
from batfuzz.limits import parse_size
from batfuzz.minimize import minimize

GENES: tuple[type[Gene[Any]], ...] = (IntGene, FloatGene, ComplexGene, BoolGene, StrGene, BytesGene, ByteArrayGene, NoneGene)
"""Every built-in gene class."""


@pytest.mark.parametrize("gene", GENES, ids=lambda g: g.__name__)
def test_random_and_mutate_keep_type(gene: type[Gene[Any]]) -> None:
    """Random and mutated values always have exactly the gene's type.

    Args:
        gene: The gene class under test.
    """
    rng = Random(0)
    for _ in range(300):
        value = gene.random(rng)
        assert type(value.value) is gene.py_type
        assert type(value.mutate(rng).value) is gene.py_type


@pytest.mark.parametrize("gene", GENES, ids=lambda g: g.__name__)
def test_shrink_keeps_type(gene: type[Gene[Any]]) -> None:
    """Every shrink proposal has the gene's type and is a new gene.

    Args:
        gene: The gene class under test.
    """
    rng = Random(1)
    for _ in range(100):
        original = gene.random(rng)
        for candidate in original.shrink():
            assert type(candidate) is gene
            assert type(candidate.value) is gene.py_type


def _int_size(value: int) -> tuple[int, bool]:
    """Order integers by distance from zero, positive before negative.

    Args:
        value: The integer.

    Returns:
        tuple[int, bool]: The absolute value and whether it is negative.
    """
    return abs(value), value < 0


def _seq_size(value: str | bytes | bytearray) -> tuple[int, int]:
    """Order sequences by length, then by the number of non-simplest items.

    Args:
        value: The string, bytes or byte array.

    Returns:
        tuple[int, int]: The length and the count of items that are not
        ``"a"`` or a zero byte.
    """
    simplest = "a" if isinstance(value, str) else 0
    return len(value), sum(item != simplest for item in value)


@pytest.mark.parametrize(
    ("gene", "size"),
    [(IntGene, _int_size), (StrGene, _seq_size), (BytesGene, _seq_size), (ByteArrayGene, _seq_size)],
    ids=["int", "str", "bytes", "bytearray"],
)
def test_shrink_proposes_strictly_simpler_values(gene: type[Gene[Any]], size: Callable[[Any], tuple[int, Any]]) -> None:
    """Every proposal is strictly simpler, so minimization always terminates.

    Args:
        gene: The gene class under test.
        size: Orders values from simple to complex.
    """
    rng = Random(2)
    for _ in range(100):
        original = gene.random(rng)
        for candidate in original.shrink():
            assert size(candidate.value) < size(original.value)


def test_shrink_of_simplest_values_is_empty() -> None:
    """The simplest value of every gene has nothing left to propose."""
    for simplest in (IntGene(0), FloatGene(0.0), ComplexGene(0j), BoolGene(False), StrGene(""), BytesGene(b""), ByteArrayGene(bytearray())):
        assert list(simplest.shrink()) == []


def test_float_shrink_handles_special_values() -> None:
    """``nan`` and infinities shrink only to zero; ``-0.0`` to ``0.0``."""
    for special in (math.nan, math.inf, -math.inf):
        assert [g.value for g in FloatGene(special).shrink()] == [0.0]
    [zero] = FloatGene(-0.0).shrink()
    assert math.copysign(1.0, zero.value) == 1.0


def test_custom_gene_without_shrink_proposes_nothing() -> None:
    """A user gene that does not override ``shrink`` keeps its value."""
    from targets import Point, PointGene

    assert list(PointGene(Point(5, 5)).shrink()) == []


def test_minimize_finds_threshold() -> None:
    """Greedy shrinking stops at the smallest value still reproducing."""
    genome = Genome({"x": IntGene(10**12), "s": StrGene("xyz<abc")})
    smallest, runs = minimize(genome, lambda g: g.genes["x"].value > 41 and "<" in g.genes["s"].value, 10_000)
    assert smallest.genes["x"].value == 42
    assert smallest.genes["s"].value == "<"
    assert 0 < runs < 10_000


def test_minimize_respects_budget() -> None:
    """No more candidates are executed than the budget allows."""
    calls: list[Genome] = []

    def reproduces(genome: Genome) -> bool:
        """Reject every candidate and count it.

        Args:
            genome: The candidate.

        Returns:
            bool: Always ``False``, so there are always more candidates.
        """
        calls.append(genome)
        return False

    _, runs = minimize(Genome({"s": StrGene("q" * 500)}), reproduces, 7)
    assert runs == len(calls) == 7


def test_minimize_keeps_input_that_cannot_be_simplified() -> None:
    """When no candidate reproduces, the very same genome is returned."""
    genome = Genome({"x": IntGene(99), "flag": BoolGene(True)})
    smallest, runs = minimize(genome, lambda g: False, 1000)
    assert smallest is genome
    assert runs == len(list(IntGene(99).shrink())) + 1


def test_genome_arguments_are_copies() -> None:
    """A target mutating its ``bytearray`` argument cannot change the genome."""
    genome = Genome({"data": ByteArrayGene(bytearray(b"abc"))})
    genome.arguments()["data"].clear()
    assert genome.genes["data"].value == bytearray(b"abc")


@pytest.mark.parametrize(
    ("text", "expected"),
    [(1024, 1024), ("64M", 64 * 1024**2), ("1.5G", int(1.5 * 1024**3)), ("512MiB", 512 * 1024**2), ("100kb", 100 * 1024)],
)
def test_parse_size(text: int | str, expected: int) -> None:
    """Memory sizes are parsed with binary units.

    Args:
        text: The size as given in the decorator.
        expected: The size in bytes.
    """
    assert parse_size(text) == expected


def test_union_lookup_flattens_and_caches() -> None:
    """Equal unions give one class, nested unions and aliases are flattened."""
    type Number = int | float
    union = Gene.for_type(int | float | None)
    assert issubclass(union, UnionGene)
    assert union.options == (IntGene, FloatGene, NoneGene)
    assert Gene.for_type(Number | None) is union
    assert Gene.for_type(int | int) is IntGene
    assert union.__name__ == "UnionGene[int | float | None]"


def test_union_generates_every_member_type() -> None:
    """Random values, mutations and crossover cover all members and keep the inner gene in sync."""
    union = Gene.for_type(int | str | bytes)
    rng = Random(2)
    seen: set[type] = set()
    gene = union.random(rng)
    for _ in range(1000):
        gene = gene.mutate(rng) if rng.random() < 0.7 else gene.crossover(union.random(rng), rng)
        assert type(gene) is union
        assert gene.value is gene.inner.value
        assert type(gene.value) is type(gene.inner).py_type
        seen.add(type(gene.value))
    assert seen == {int, str, bytes}


def test_union_shrink_keeps_member_type() -> None:
    """Minimizing a union value never switches to another member type."""
    union = Gene.for_type(int | str)
    candidates = list(union.from_value("hello").shrink())
    assert candidates
    assert all(type(c.value) is str for c in candidates)


def test_union_from_value_prefers_exact_type() -> None:
    """Seeds are stored in the gene of their exact type, falling back to subclasses."""
    assert type(Gene.for_type(int | bool).from_value(True).inner) is BoolGene
    assert type(Gene.for_type(int | str).from_value(True).inner) is IntGene
    with pytest.raises(ValueError, match="does not match"):
        Gene.for_type(int | str).from_value(b"x")


def test_union_with_unregistered_member_is_rejected() -> None:
    """A union is supported only when every member has a gene."""
    with pytest.raises(KeyError):
        Gene.for_type(int | list[int])
