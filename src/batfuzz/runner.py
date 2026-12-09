"""Run discovered fuzz targets in worker processes.

This module loads registered targets, fuzzes each target in a separate
worker process, so a target that kills its process does not affect the
others, and reports the results in the terminal and in a log file as soon
as every target finishes.
"""

from collections import deque
from concurrent.futures import FIRST_COMPLETED, Future, ProcessPoolExecutor, wait
from concurrent.futures.process import BrokenProcessPool
from contextlib import nullcontext
from multiprocessing.context import BaseContext
from pathlib import Path
import multiprocessing as mp
import os

from batfuzz.discovery import collect_files, load_file
from batfuzz.report import Console, LogFile, Summary
from batfuzz.fuzzer import FuzzReport, fuzz_target
from batfuzz.registry import _registry


def _run_one(file: str, qualname: str, iterations: int | None, seed: int | None) -> FuzzReport:
    """Load a file and fuzz one registered target.

    Runs inside a worker process, so the file is loaded again to register
    its targets in this process.

    Args:
        file: Path to the file containing the target.
        qualname: Qualified name of the registered target.
        iterations: Iteration override, or ``None`` to use the target's own.
        seed: Seed of the random number generator, or ``None``.

    Returns:
        FuzzReport: The results of fuzzing the target.
    """
    load_file(file)
    target = _registry[(file, qualname)]
    return fuzz_target(target, iterations, seed)


def _start(job: tuple[str, str], iterations: int | None, seed: int | None, ctx: BaseContext) -> tuple[ProcessPoolExecutor, Future[FuzzReport]]:
    """Start fuzzing one target in a new single-worker executor.

    Every target gets its own executor with exactly one worker process, so a
    worker that dies (for example on a segfault) breaks only the executor of
    its own target, and every target starts in a fresh interpreter.

    Args:
        job: File and qualified name of the target.
        iterations: Iteration override, or ``None`` to use the target's own.
        seed: Seed of the random number generator, or ``None``.
        ctx: The ``spawn`` multiprocessing context.

    Returns:
        tuple[ProcessPoolExecutor, Future[FuzzReport]]: The executor, which
        must be shut down once the future is done, and the future of the
        report.
    """
    executor = ProcessPoolExecutor(max_workers=1, mp_context=ctx)
    return executor, executor.submit(_run_one, *job, iterations, seed)


def run_all(paths: list[str], workers: int | None = None, iterations: int | None = None, seed: int | None = None, log_path: Path | None = Path("batfuzz.log")) -> int:
    """Fuzz all discovered targets in separate worker processes.

    Targets are discovered in the main process, then each one is fuzzed in
    its own worker process started with the ``spawn`` method, at most
    ``workers`` at the same time. Every target runs in a separate
    single-worker ``ProcessPoolExecutor``, isolating the targets from each
    other and from the fuzzer: a worker that dies affects only its own
    target. Results are printed and logged in the order the targets finish.
    A target that cannot be fuzzed is reported as ``ERROR``; a target whose
    worker process dies (for example on a segfault or ``os._exit``) is
    reported as ``DIED``. On ``KeyboardInterrupt`` all running workers are
    terminated.

    Args:
        paths: Paths to search for target files.
        workers: Maximum number of targets fuzzed at the same time, or
            ``None`` to use the number of CPUs available to the process.
        iterations: Number of executions for every target, overriding the
            value given in the decorator.
        seed: Base random seed. Target ``i`` (in discovery order) uses
            ``seed + i``, making the whole run reproducible.
        log_path: Where to write the detailed log, or ``None`` for no log.

    Returns:
        int: ``1`` if a crash, timeout or invalid return was found or a
        target failed, otherwise ``0``.

    Raises:
        ValueError: If ``workers`` is smaller than 1.
    """
    if workers is not None and workers < 1:
        raise ValueError(f"workers must be at least 1, got {workers}")
    for f in collect_files(paths):
        load_file(f)
    jobs = list(_registry)
    console = Console()
    console.header(len(jobs), workers, log_path)
    if not jobs:
        console.error("ERROR", ", ".join(paths), "*", "no @fuzz targets found")
        return 1
    limit = workers or os.process_cpu_count() or 1
    summary = Summary()
    ctx = mp.get_context("spawn")
    queue = deque((job, None if seed is None else seed + i) for i, job in enumerate(jobs))
    running: dict[Future[FuzzReport], tuple[ProcessPoolExecutor, tuple[str, str]]] = {}
    with LogFile(log_path) if log_path is not None else nullcontext() as log:
        if log is not None:
            log.header(paths, workers, iterations, seed)
        try:
            while queue or running:
                while queue and len(running) < limit:
                    job, job_seed = queue.popleft()
                    executor, future = _start(job, iterations, job_seed, ctx)
                    running[future] = (executor, job)
                done, _ = wait(running, return_when=FIRST_COMPLETED)
                for fut in done:
                    executor, (file, qualname) = running.pop(fut)
                    executor.shutdown(wait=True)
                    try:
                        report = fut.result()
                    except BrokenProcessPool:
                        status, message = "DIED", "worker process died (segfault, out of memory or os._exit?)"
                    except KeyboardInterrupt:
                        raise
                    except BaseException as exc:
                        status, message = "ERROR", f"{type(exc).__name__}: {exc}"
                    else:
                        summary.add(report)
                        console.report(report)
                        if log is not None:
                            log.report(report)
                        continue
                    summary.add_error()
                    console.error(status, file, qualname, message)
                    if log is not None:
                        log.error(status, file, qualname, message)
        finally:
            for executor, _ in running.values():
                executor.terminate_workers()
                executor.shutdown(wait=True, cancel_futures=True)
        console.summary(summary, log_path)
        if log is not None:
            log.summary(summary)
    return 1 if summary.crashes or summary.timeouts or summary.invalid_returns or summary.errors else 0
