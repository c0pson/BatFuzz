"""Fuzzing loop - evolving inputs for a single target function.

Ties together genomes, fitness and population: every generation is executed
against the target under coverage measurement, scored by novelty and evolved
into the next generation, until the iteration budget is used up. Unique
crashes and warnings are collected into a ``FuzzReport``, and the input of
every finding except timeouts is minimized at the end of the run.
"""

from contextlib import closing
from dataclasses import dataclass, field
from typing import Any
import random
import time

from batfuzz.fitness import CoverageTracer, Crash, EmittedWarning, Execution, Fitness, execute
from batfuzz.minimize import minimize
from batfuzz.genome import Genome, schema_of
from batfuzz.limits import memory_limit
from batfuzz.typecheck import describe_hint, return_type_of
from batfuzz.population import EvolutionConfig, Population
from batfuzz.registry import TargetFunc


@dataclass
class Finding:
    """A unique crash, memory error, timeout or warning found while fuzzing.

    Attributes:
        kind: ``"crash"``, ``"memory"`` (a ``MemoryError``, usually caused by
            exceeding the target's memory limit), ``"timeout"`` (the target's
            time limit was exceeded; the location is where it was
            interrupted), ``"return"`` (the return value did not match the
            return type hint; the location is the ``def`` line) or
            ``"warning"``.
        category: The exception or warning class name.
        message: The message of the first occurrence.
        file: File where the problem occurred.
        line: Line where the problem occurred.
        arguments: ``repr`` of every argument of the input that triggers
            it, keyed by parameter name. This is the minimized input when
            minimization simplified it, otherwise the first input that
            triggered it.
        generation: Generation in which it was found first.
        execution: Number of the execution (starting at 1) that found it first.
        count: How many executions triggered it in total, not counting
            executions made during minimization.
        original: ``repr`` of every argument of the first input that
            triggered it, if minimization simplified it, otherwise ``None``.
    """
    kind: str
    category: str
    message: str
    file: str
    line: int
    arguments: dict[str, str]
    generation: int
    execution: int
    count: int = 1
    original: dict[str, str] | None = None


@dataclass(frozen=True)
class GenerationStats:
    """Progress of the genetic algorithm after one generation.

    Attributes:
        generation: Number of the generation.
        executions: Total number of executions so far.
        coverage: Total number of lines and branches covered so far.
        best_fitness: Highest fitness score within the generation.
        findings: Total number of unique findings so far.
    """
    generation: int
    executions: int
    coverage: int
    best_fitness: float
    findings: int


@dataclass
class FuzzReport:
    """Result of fuzzing a single target.

    Attributes:
        qualname: Qualified name of the target function.
        file: Path of the file containing the target.
        executions: Number of times the target was executed.
        duration: Total fuzzing time in seconds.
        coverage: Number of lines and branches covered.
        findings: Unique crashes and warnings, in the order they were found.
        history: Statistics of every generation.
        mem_limit: The memory limit of the target in bytes, or ``None``.
        timeout: The time limit of the target in seconds, or ``None``.
        returns: Description of the checked return type hint, or ``None``
            if return values were not checked.
        minimize_runs: Number of executions made while minimizing the
            inputs of the findings, not included in ``executions``.
    """
    qualname: str
    file: str
    mem_limit: int | None = None
    timeout: float | None = None
    returns: str | None = None
    executions: int = 0
    duration: float = 0.0
    coverage: int = 0
    findings: list[Finding] = field(default_factory=list)
    history: list[GenerationStats] = field(default_factory=list)
    minimize_runs: int = 0

    @property
    def failures(self) -> list[Finding]:
        """Unique findings that make the target fail.

        Returns:
            list[Finding]: All findings except warnings.
        """
        return [f for f in self.findings if f.kind != "warning"]

    @property
    def crashes(self) -> list[Finding]:
        """Unique crashes, including memory errors.

        Returns:
            list[Finding]: Findings of kind ``"crash"`` or ``"memory"``.
        """
        return [f for f in self.findings if f.kind in ("crash", "memory")]

    @property
    def timeouts(self) -> list[Finding]:
        """Unique timeouts. A target has at most one.

        Returns:
            list[Finding]: Findings of kind ``"timeout"``.
        """
        return [f for f in self.findings if f.kind == "timeout"]

    @property
    def invalid_returns(self) -> list[Finding]:
        """Unique invalid return values. A target has at most one.

        Returns:
            list[Finding]: Findings of kind ``"return"``.
        """
        return [f for f in self.findings if f.kind == "return"]

    @property
    def warnings(self) -> list[Finding]:
        """Unique warnings.

        Returns:
            list[Finding]: Findings of kind ``"warning"``.
        """
        return [f for f in self.findings if f.kind == "warning"]


def _problems(execution: Execution) -> dict[tuple[Any, ...], Crash | EmittedWarning]:
    """Collect the crash and warnings of an execution by their finding key.

    The key of a problem is its kind followed by its signature, so problems
    with equal keys are the same finding. A crash is keyed with its own kind
    (``"crash"``, ``"memory"``, ``"timeout"`` or ``"return"``, see
    ``Crash``), every warning with ``"warning"``.

    Args:
        execution: The result of the execution.

    Returns:
        dict[tuple[Any, ...], Crash | EmittedWarning]: The problems of the
        execution keyed by kind and signature.
    """
    problems: dict[tuple[Any, ...], Crash | EmittedWarning] = {("warning", *w.signature): w for w in execution.warnings}
    if execution.crash is not None:
        problems[(execution.crash.kind, *execution.crash.signature)] = execution.crash
    return problems


def _arguments(genome: Genome) -> dict[str, str]:
    """Describe the arguments of an input for the report.

    Args:
        genome: The input.

    Returns:
        dict[str, str]: ``repr`` of every argument, keyed by parameter name.
    """
    return {name: repr(gene.value) for name, gene in genome.genes.items()}


def _record(findings: dict[tuple[Any, ...], Finding], inputs: dict[tuple[Any, ...], Genome], execution: Execution, genome: Genome, generation: int, number: int) -> None:
    """Add the crash and warnings of an execution to the findings.

    Problems already found only increase their ``count``. New problems store
    the ``repr`` of the input that triggered them, taken from the genome so
    that changes made by the target to its arguments are not visible, and
    the genome itself for later minimization.

    Args:
        findings: Findings keyed by kind and signature, updated in place.
        inputs: First input of every finding, keyed like ``findings`` and
            updated in place.
        execution: The result of the execution.
        genome: The input of the execution.
        generation: The current generation.
        number: Number of the execution, starting at 1.
    """
    for key, problem in _problems(execution).items():
        if key in findings:
            findings[key].count += 1
            continue
        category = problem.exc_type if isinstance(problem, Crash) else problem.category
        findings[key] = Finding(
            kind=key[0],
            category=category,
            message=problem.message,
            file=problem.file,
            line=problem.line,
            arguments=_arguments(genome),
            generation=generation,
            execution=number,
        )
        inputs[key] = genome


def _minimize_findings(target: TargetFunc, findings: dict[tuple[Any, ...], Finding], inputs: dict[tuple[Any, ...], Genome], tracer: CoverageTracer, returns: object | None) -> int:
    """Minimize the inputs of all findings except timeouts.

    A candidate input reproduces a finding when executing it produces a
    problem with the same kind and signature, so it fails with the same
    exception at the same location, or emits the same warning. Every
    candidate runs under the same time limit, memory limit and return type
    check as during fuzzing. Timeouts are not minimized, because every
    reproducing candidate would take the whole time limit. When an input
    was simplified, the finding shows the simpler input and its message,
    and keeps the first input in ``Finding.original``.

    Args:
        target: The fuzzed target. ``target.minimize`` is the maximum number
            of executions per finding, ``0`` disables minimization.
        findings: Findings keyed by kind and signature, updated in place.
        inputs: First input of every finding, keyed like ``findings``.
        tracer: The coverage tracer of the fuzzing session.
        returns: The checked return type hint, or ``None``.

    Returns:
        int: The total number of executions used for minimization.
    """
    total = 0
    if target.minimize <= 0:
        return total
    for key, finding in findings.items():
        if finding.kind == "timeout":
            continue
        last: list[Crash | EmittedWarning] = []

        def reproduces(genome: Genome) -> bool:
            """Execute a candidate and check whether it triggers the finding.

            Args:
                genome: The candidate input.

            Returns:
                bool: ``True`` if the candidate triggers the same finding.
            """
            problem = _problems(execute(target.func, genome.arguments(), tracer, target.timeout, returns)).get(key)
            if problem is not None:
                last.append(problem)
            return problem is not None

        smallest, runs = minimize(inputs[key], reproduces, target.minimize)
        total += runs
        if smallest is not inputs[key]:
            finding.original = finding.arguments
            finding.arguments = _arguments(smallest)
            finding.message = last[-1].message
    return total


def fuzz_target(target: TargetFunc, iterations: int | None = None, rng_seed: int | None = None, config: EvolutionConfig | None = None) -> FuzzReport:
    """Fuzz a target function with the genetic algorithm.

    The first generation contains the target's seeds and random inputs.
    Every genome is executed once, scored by ``Fitness`` and the population
    is evolved, until ``iterations`` executions were made. The last
    generation may be executed only partially to respect the budget. The
    target's ``mem_limit`` is active for the whole fuzzing loop, and every
    execution is interrupted after the target's ``timeout``. Unless
    ``check_return`` is disabled, every return value is checked against the
    target's return type hint. Each timed out
    execution takes the full time limit, so a low limit keeps runs short.
    Finally, the inputs of the findings are minimized, see
    ``_minimize_findings``; these executions do not count towards
    ``iterations``.

    Args:
        target: The registered target.
        iterations: Number of executions, overriding ``target.iterations``.
        rng_seed: Seed of the random number generator, for reproducible runs.
            ``None`` gives a different run every time.
        config: Parameters of the genetic algorithm. Defaults to
            ``EvolutionConfig()``.

    Returns:
        FuzzReport: Unique findings, coverage and progress of the run.

    Raises:
        TypeError: If the target's parameters cannot be fuzzed, or its
            ``types`` do not match them, see ``schema_of``.
        ValueError: If a seed does not match the target's parameters.
        RuntimeError: If a memory limit is set on a platform other than
            Linux, or a timeout on a platform without ``SIGALRM``.
    """
    budget = target.iterations if iterations is None else iterations
    schema = schema_of(target.func, target.types)
    rng = random.Random(rng_seed)
    population = Population.initial(schema, rng, config, target.seeds)
    fitness = Fitness()
    findings: dict[tuple[Any, ...], Finding] = {}
    inputs: dict[tuple[Any, ...], Genome] = {}
    returns = return_type_of(target.func) if target.check_return else None
    report = FuzzReport(
        target.qualname,
        target.file,
        target.mem_limit,
        target.timeout,
        None if returns is None else describe_hint(returns),
    )
    start = time.perf_counter()
    with closing(CoverageTracer()) as tracer, memory_limit(target.mem_limit):
        while report.executions < budget:
            scores: list[float] = []

            for genome in population.genomes[: budget - report.executions]:
                execution = execute(target.func, genome.arguments(), tracer, target.timeout, returns)
                report.executions += 1
                scores.append(fitness.score(execution))
                _record(findings, inputs, execution, genome, population.generation, report.executions)
            
            report.history.append(
                GenerationStats(
                    generation=population.generation,
                    executions=report.executions,
                    coverage=len(tracer.covered),
                    best_fitness=max(scores),
                    findings=len(findings),
                )
            )
            if len(scores) < len(population.genomes):
                break
            population = population.evolve(scores, rng)
        report.coverage = len(tracer.covered)
        report.minimize_runs = _minimize_findings(target, findings, inputs, tracer, returns)
    report.duration = time.perf_counter() - start
    report.findings = list(findings.values())
    return report
