"""Run discovered fuzz targets in worker processes.

This module loads registered targets, executes each target in a separate
process, and reports crashes or worker failures.
"""

from concurrent.futures import ProcessPoolExecutor, as_completed
from concurrent.futures.process import BrokenProcessPool
import multiprocessing as mp

from batfuzz.discovery import collect_files, load_file
from batfuzz.registry import _registry
from batfuzz.fuzzer import fuzz_target

def _run_one(file, qualname):
    """Load a file and fuzz one registered target.

    Args:
        file: Path to the file containing the target.
        qualname: Qualified name of the registered target.

    Returns:
        The crashes found while fuzzing the target.
    """
    load_file(file)
    target = _registry[(file, qualname)]
    return fuzz_target(target.func, target.iterations)

def run_all(paths, workers=None) -> int:
    """Fuzz all discovered targets in separate worker processes.

    Args:
        paths: Paths to search for target files.
        workers: Maximum number of worker processes, or ``None`` to use the
            executor's default.

    Returns:
        ``1`` if crashes or worker failures were found; otherwise, ``0``.
    """
    for f in collect_files(paths):
        load_file(f)
    jobs = list(_registry)
    found = 0
    ctx = mp.get_context("spawn")
    with ProcessPoolExecutor(max_workers=workers, mp_context=ctx) as pool:
        futures = {pool.submit(_run_one, f, q): q for f, q in jobs}
        for fut in as_completed(futures):
            qualname = futures[fut]
            try:
                crashes = fut.result()
            except BrokenProcessPool:
                print(f"[!] {qualname}: worker died (segfault?)")
                found += 1
                continue
            for c in crashes:
                print(f"[!] {qualname}: {c['exc_type']} on input {c['input']!r}")
            found += len(crashes)
    return 1 if found else 0
