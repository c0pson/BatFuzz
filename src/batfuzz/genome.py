"""Genomes - complete sets of arguments for a fuzzed function.

A genome holds one gene for every fuzzed parameter of the target function,
so a single genome describes a single call of the target. Which gene is
used for a parameter is decided by its type hint, collected once into a
schema by ``schema_of``.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Self
import inspect
from random import Random
import typing
import copy

from batfuzz.genes import Gene

type Schema = dict[str, type[Gene[Any]]]
"""Mapping of parameter names to the gene classes generating their values."""


def schema_of(func: Callable[..., Any], types: tuple[Any, ...] | None = None) -> Schema:
    """Build the schema of a function from its signature and type hints.

    Decorator wrappers are unwrapped first. Parameters are processed in
    declaration order and ``*args`` and ``**kwargs`` are always skipped.

    Without ``types``, parameters without a type hint but with a default
    value are skipped (the default is used), and every other parameter is
    mapped to the gene registered for its type hint.

    With ``types``, the type hints are ignored: the types are assigned to
    the remaining parameters one by one, in declaration order, so every
    parameter is fuzzed, including untyped ones and ones with a default.

    A type hint or explicit type may also be a union such as ``int | str``
    or a ``type`` alias of one, see ``Gene.for_type``.

    Args:
        func: The function to fuzz.
        types: Explicit types of the parameters, overriding the type hints,
            or ``None`` to use the type hints.

    Returns:
        Schema: Parameter names mapped to gene classes, in declaration order.

    Raises:
        TypeError: If a parameter is positional-only, has neither a type
            hint nor a default value, its type has no registered gene, or
            ``types`` does not give exactly one type per parameter.
    """
    func = inspect.unwrap(func)
    params = [
        p for p in inspect.signature(func).parameters.values()
        if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)
    ]
    for param in params:
        if param.kind is param.POSITIONAL_ONLY:
            raise TypeError(
                f"{func.__qualname__}: positional-only parameter {param.name!r} is not supported"
            )
    if types is not None:
        if len(types) != len(params):
            names = ", ".join(p.name for p in params) or "none"
            raise TypeError(f"{func.__qualname__}: types gives {len(types)} type(s), but the function has {len(params)} parameter(s) to fuzz ({names})")
        chosen: dict[str, Any] = {p.name: tp for p, tp in zip(params, types)}
    else:
        hints = typing.get_type_hints(func)
        chosen = {}
        for param in params:
            tp = hints.get(param.name)
            if tp is None:
                if param.default is not param.empty:
                    continue
                raise TypeError(f"{func.__qualname__}: parameter {param.name!r} needs a type hint or a default value")
            chosen[param.name] = tp
    schema: Schema = {}
    for name, tp in chosen.items():
        try:
            schema[name] = Gene.for_type(tp)
        except (KeyError, TypeError):
            raise TypeError(f"{func.__qualname__}: no gene registered for type {tp!r} of parameter {name!r}; subclass Gene with py_type set to the type (or to each member of a union) to support it") from None
    return schema


@dataclass(frozen=True)
class Genome:
    """Immutable set of genes describing one call of the target function.

    Attributes:
        genes: Parameter names mapped to genes holding their values, in the
            order of the schema the genome was created from.
    """
    genes: dict[str, Gene[Any]]

    @classmethod
    def random(cls, schema: Schema, rng: Random) -> Self:
        """Create a genome with a random gene for every parameter.

        Args:
            schema: The schema of the target function.
            rng: Random number generator.

        Returns:
            Self: A new genome with random values.
        """
        return cls({name: gene.random(rng) for name, gene in schema.items()})

    @classmethod
    def from_values(cls, schema: Schema, values: Mapping[str, Any]) -> Self:
        """Create a genome from user provided argument values.

        Used to load seed inputs into the initial population. Values are
        wrapped in the gene class of their parameter by ``Gene.from_value``,
        which for a union picks the member matching the value's type.

        Args:
            schema: The schema of the target function.
            values: Parameter names mapped to argument values. Must contain
                exactly the parameters of the schema.

        Returns:
            Self: A new genome holding the given values.

        Raises:
            ValueError: If a parameter of the schema is missing from
                ``values``, ``values`` contains an unknown parameter, or a
                value matches no member of its parameter's union type.
        """
        missing = schema.keys() - values.keys()
        unknown = values.keys() - schema.keys()
        if missing or unknown:
            raise ValueError(
                f"seed does not match the schema: missing {sorted(missing)}, unknown {sorted(unknown)}"
            )
        return cls({name: gene.from_value(values[name]) for name, gene in schema.items()})

    def mutate(self, rng: Random, rate: float) -> Self:
        """Create a copy of the genome with some genes mutated.

        Every gene is mutated independently with probability ``rate``. If no
        gene was selected, one random gene is mutated anyway, so the child
        always differs from its parent in at least one mutation. A genome
        without genes is returned unchanged.

        Args:
            rng: Random number generator.
            rate: Probability of mutating each gene, between ``0`` and ``1``.

        Returns:
            Self: A new genome with mutated genes.
        """
        if not self.genes:
            return self
        chosen = {name for name in self.genes if rng.random() < rate}
        if not chosen:
            chosen = {rng.choice(list(self.genes))}
        return type(self)({
            name: gene.mutate(rng) if name in chosen else gene
            for name, gene in self.genes.items()
        })

    def replace(self, name: str, gene: Gene[Any]) -> Self:
        """Create a copy of the genome with one gene replaced.

        Args:
            name: The parameter whose gene is replaced.
            gene: The new gene of the parameter.

        Returns:
            Self: A new genome, identical except for ``name``.
        """
        return type(self)({**self.genes, name: gene})

    def arguments(self) -> dict[str, Any]:
        """Return the keyword arguments for a call of the target function.

        Values are deep copies, so a target that modifies its arguments in
        place (for example a ``bytearray``) cannot change the genome.

        Returns:
            dict[str, Any]: Parameter names mapped to argument values.
        """
        return {name: copy.deepcopy(gene.value) for name, gene in self.genes.items()}
