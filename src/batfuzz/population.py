"""Population - the generations of inputs evolved by the genetic algorithm.

A population is the current generation of genomes together with an archive
of the best inputs found so far. Because fitness is novelty-based, an input
scores well only once (re-running it discovers nothing new), so instead of
classic elitism the archive keeps successful inputs available as parents
while every generation consists of fresh children.
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Self
import random

from batfuzz.crossover import crossover
from batfuzz.genome import Genome, Schema


@dataclass(frozen=True)
class EvolutionConfig:
    """Parameters of the genetic algorithm.

    Attributes:
        size: Number of genomes in every generation.
        archive_size: Maximum number of best inputs kept as parents.
        tournament: Number of candidates competing in a tournament selection.
        crossover_rate: Probability that a child has two parents.
        mutation_rate: Probability of mutating each gene of a child.
        immigrant_rate: Probability that a child is a completely random
            genome, which keeps diversity when evolution stagnates.
    """
    size: int = 64
    archive_size: int = 32
    tournament: int = 3
    crossover_rate: float = 0.5
    mutation_rate: float = 0.3
    immigrant_rate: float = 0.05

    def __post_init__(self) -> None:
        """Validate the parameters.

        Raises:
            ValueError: If a size is not positive, ``archive_size`` is
                negative or a rate is outside of ``[0, 1]``.
        """
        if self.size < 1 or self.tournament < 1:
            raise ValueError("size and tournament must be at least 1")
        if self.archive_size < 0:
            raise ValueError("archive_size must not be negative")
        for name in ("crossover_rate", "mutation_rate", "immigrant_rate"):
            if not 0.0 <= getattr(self, name) <= 1.0:
                raise ValueError(f"{name} must be between 0 and 1")


@dataclass(frozen=True)
class Individual:
    """A genome together with its fitness score.

    Attributes:
        genome: The evaluated input.
        fitness: The score given by the fitness function.
    """
    genome: Genome
    fitness: float


@dataclass(frozen=True)
class Population:
    """One generation of the genetic algorithm.

    Attributes:
        schema: The schema of the target function.
        genomes: The genomes of the current generation, waiting to be
            evaluated.
        config: Parameters of the genetic algorithm.
        archive: The best individuals found so far, best first. Only
            individuals with a positive fitness are archived.
        generation: Number of the current generation, starting at ``0``.
    """
    schema: Schema
    genomes: tuple[Genome, ...]
    config: EvolutionConfig
    archive: tuple[Individual, ...] = ()
    generation: int = 0

    @classmethod
    def initial(cls, schema: Schema, rng: random.Random, config: EvolutionConfig | None = None, seeds: Iterable[Mapping[str, Any]] = ()) -> Self:
        """Create the first generation.

        User provided seeds come first, followed by random genomes until the
        generation has ``config.size`` genomes. Seeds beyond that size are
        ignored.

        Args:
            schema: The schema of the target function.
            rng: Random number generator.
            config: Parameters of the genetic algorithm. Defaults to
                ``EvolutionConfig()``.
            seeds: Initial inputs, each mapping parameter names to values.

        Returns:
            Self: The population of generation ``0``.

        Raises:
            ValueError: If a seed does not match the schema.
        """
        config = config or EvolutionConfig()
        genomes = [Genome.from_values(schema, seed) for seed in seeds][: config.size]
        while len(genomes) < config.size:
            genomes.append(Genome.random(schema, rng))
        return cls(schema, tuple(genomes), config)

    def evolve(self, fitness: Sequence[float], rng: random.Random) -> Self:
        """Create the next generation from the scored current one.

        First the archive is updated with the current individuals that have
        a positive fitness, keeping the ``archive_size`` best ones. Then each
        child is, with probability ``immigrant_rate``, a random genome, and
        otherwise a parent picked by tournament selection, crossed over with
        a second tournament winner with probability ``crossover_rate``, and
        finally mutated with ``mutation_rate``. Parents are selected from
        both the current generation and the archive.

        Args:
            fitness: Score of every genome, in the order of ``genomes``.
            rng: Random number generator.

        Returns:
            Self: The population of the next generation.

        Raises:
            ValueError: If the number of scores differs from the number of
                genomes.
        """
        if len(fitness) != len(self.genomes):
            raise ValueError(f"expected {len(self.genomes)} fitness scores, got {len(fitness)}")
        scored = [Individual(g, f) for g, f in zip(self.genomes, fitness)]
        archive = sorted(
            [*self.archive, *(i for i in scored if i.fitness > 0)],
            key=lambda i: i.fitness,
            reverse=True,
        )[: self.config.archive_size]
        pool = scored + archive
        children: list[Genome] = []
        while len(children) < self.config.size:
            if rng.random() < self.config.immigrant_rate:
                children.append(Genome.random(self.schema, rng))
                continue
            child = self._tournament(pool, rng)
            if rng.random() < self.config.crossover_rate:
                child = crossover(child, self._tournament(pool, rng), rng)
            children.append(child.mutate(rng, self.config.mutation_rate))
        return replace(
            self,
            genomes=tuple(children),
            archive=tuple(archive),
            generation=self.generation + 1,
        )

    def _tournament(self, pool: Sequence[Individual], rng: random.Random) -> Genome:
        """Select a parent by tournament selection.

        ``config.tournament`` individuals are drawn from the pool without
        replacement and the fittest one wins. Ties are won by the first
        drawn, so equally fit individuals are chosen at random.

        Args:
            pool: The individuals to select from. Must not be empty.
            rng: Random number generator.

        Returns:
            Genome: The genome of the winner.
        """
        contenders = rng.sample(pool, k=min(self.config.tournament, len(pool)))
        return max(contenders, key=lambda i: i.fitness).genome
