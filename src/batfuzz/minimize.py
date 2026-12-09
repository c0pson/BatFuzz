"""Input minimization - simplifying inputs that triggered a finding.

The input that first triggered a finding is usually large and random, so it
hides what actually causes the problem. ``minimize`` repeatedly replaces one
gene of the input by a simpler version proposed by ``Gene.shrink`` and keeps
the change only if the simpler input still triggers the same finding. The
result is an input in which no single gene can be simplified further without
losing the finding, within a limited number of executions.
"""

from collections.abc import Callable

from batfuzz.genome import Genome


def minimize(genome: Genome, reproduces: Callable[[Genome], bool], budget: int) -> tuple[Genome, int]:
    """Greedily simplify an input while it keeps triggering a finding.

    Genes are simplified one after another. For the current gene, the
    proposals of ``Gene.shrink`` are tried in order and the first one that
    still reproduces the finding is accepted, after which the gene is shrunk
    again from its new value. When no proposal is accepted, the next gene is
    processed. Passes over all genes are repeated until a whole pass makes
    no change, because simplifying one argument can allow simplifying
    another. ``genome`` itself is not executed again.

    Args:
        genome: The input that triggered the finding.
        reproduces: Executes a candidate input and tells whether it
            triggers the same finding.
        budget: Maximum number of candidate executions.

    Returns:
        tuple[Genome, int]: The simplest input found, which is ``genome``
        itself if nothing could be simplified, and the number of executions
        used.
    """
    runs = 0
    changed = True
    while changed:
        changed = False
        for name in list(genome.genes):
            progress = True
            while progress:
                progress = False
                for candidate in genome.genes[name].shrink():
                    if runs >= budget:
                        return genome, runs
                    runs += 1
                    trial = genome.replace(name, candidate)
                    if reproduces(trial):
                        genome, changed, progress = trial, True, True
                        break
    return genome, runs
