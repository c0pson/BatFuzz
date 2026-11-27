"""Run discovered fuzz targets in worker processes.

This module loads registered targets, fuzzes each target in a separate
process, and reports the results in the terminal and in a log file as soon
as every target finishes.
"""

from concurrent.futures import ProcessPoolExecutor, as_completed
from concurrent.futures.process import BrokenProcessPool
from contextlib import nullcontext
import multiprocessing as mp
from pathlib import Path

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


def run_all(paths: list[str], workers: int | None = None, iterations: int | None = None, seed: int | None = None, log_path: Path | None = Path("batfuzz.log")) -> int:
    """Fuzz all discovered targets in separate worker processes.

    Targets are discovered in the main process, then each one is fuzzed in
    a worker started with the ``spawn`` method, isolating the targets from
    each other and from the fuzzer. Results are printed and logged in the
    order the targets finish. A target that cannot be fuzzed is reported as
    ``ERROR``; if a worker process dies (for example on a segfault), the
    affected targets are reported as ``DIED``.

    Args:
        paths: Paths to search for target files.
        workers: Maximum number of worker processes, or ``None`` to use the
            executor's default.
        iterations: Number of executions for every target, overriding the
            value given in the decorator.
        seed: Base random seed. Target ``i`` (in discovery order) uses
            ``seed + i``, making the whole run reproducible.
        log_path: Where to write the detailed log, or ``None`` for no log.

    Returns:
        int: ``1`` if a crash, timeout or invalid return was found or a
        target failed, otherwise ``0``.
    """
    for f in collect_files(paths):
        load_file(f)
    jobs = list(_registry)
    console = Console()
    console.header(len(jobs), workers, log_path)
    if not jobs:
        console.error("ERROR", ", ".join(paths), "*", "no @fuzz targets found")
        return 1
    summary = Summary()
    ctx = mp.get_context("spawn")
    with (
        LogFile(log_path) if log_path is not None else nullcontext() as log,
        ProcessPoolExecutor(max_workers=workers, mp_context=ctx) as pool,
    ):
        if log is not None:
            log.header(paths, workers, iterations, seed)
        futures = {
            pool.submit(_run_one, f, q, iterations, None if seed is None else seed + i): (f, q)
            for i, (f, q) in enumerate(jobs)
        }
        for fut in as_completed(futures):
            file, qualname = futures[fut]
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
        console.summary(summary, log_path)
        if log is not None:
            log.summary(summary)
    return 1 if summary.crashes or summary.timeouts or summary.invalid_returns or summary.errors else 0
