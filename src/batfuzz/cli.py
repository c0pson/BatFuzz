"""Command Line Interface (CLI)

Contains the main function of the BatFuzz fuzzer. Main function is
used to parse the user arguments. This function is later exposed to
the `__main__.py` file as it can be run from command prompt:

```python
python -m batfuzz target_dir
```
"""

from pathlib import Path
import argparse

from batfuzz.runner import run_all
from batfuzz import __version__


def main() -> int:
    """Main function that parses the user arguments
    and passes them to the backend of the BatFuzz.

    Returns:
        int: Exit code - `0` all targets were fuzzed - no bugs found, `1` at least one crash found or a target could not be fuzzed
    """
    parser = argparse.ArgumentParser(
        prog="batfuzz",
        description="Fuzz Python functions decorated with @fuzz using genetic input generation.",
    )
    parser.add_argument(
        "-V", "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="show the installed version and exit",
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="files or directories with @fuzz targets",
    )
    parser.add_argument(
        "-w", "--workers",
        type=int,
        default=None,
        help="parallel workers (default: number of CPUs)",
    )
    parser.add_argument(
        "-n", "--iterations",
        type=int,
        default=None,
        help="override iterations for all targets",
    )
    parser.add_argument(
        "-s", "--seed",
        type=int,
        default=None,
        help="random seed for reproducible runs",
    )
    parser.add_argument(
        "-l", "--log",
        type=Path,
        default=Path("batfuzz.log"),
        help="path of the detailed log file (default: batfuzz.log)",
    )
    parser.add_argument(
        "--no-log",
        action="store_true",
        help="do not write a log file",
    )
    args = parser.parse_args()
    if args.workers is not None and args.workers < 1:
        parser.error("--workers must be at least 1")
    return run_all(
        args.paths,
        workers=args.workers,
        iterations=args.iterations,
        seed=args.seed,
        log_path=None if args.no_log else args.log,
    )
