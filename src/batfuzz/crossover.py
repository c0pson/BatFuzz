"""Crossover - combining two parent genomes into a child genome."""

import random

from batfuzz.genome import Genome


def crossover(a: Genome, b: Genome, rng: random.Random) -> Genome:
    """Create a child genome from two parents of the same schema.

    Every parameter is combined independently with ``Gene.crossover`` of the
    first parent's gene. By default this picks the gene of one of the two
    parents (uniform crossover), while sequence genes such as strings and
    bytes splice both parent values together.

    Args:
        a: The first parent.
        b: The second parent, created from the same schema as ``a``.
        rng: Random number generator.

    Returns:
        Genome: The child genome.
    """
    return Genome({name: gene.crossover(b.genes[name], rng) for name, gene in a.genes.items()})
