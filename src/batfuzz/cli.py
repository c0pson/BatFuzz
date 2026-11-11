"""Command Line Interface (CLI)

Contains the main function of the BatFuzz fuzzer. Main function is 
used to parse the user arguments. This function is later exposed to
the `__main__.py` file as it can be run from command prompt: 

```python
python -m batfuzz target_dir
```
"""

import argparse
from batfuzz.runner import run_all

def main() -> int:
    """Main function that parses the user arguments 
    and passes them to the backend of the BatFuzz.

    Returns:
        int: Exit code - `0` all targets were fuzzed - no bugs found, `1` at least one crash or exception found
    """
    parser = argparse.ArgumentParser(
        prog="batfuzz"
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="files or directories with @fuzz_target functions"
    )
    parser.add_argument(
        "-w", "--workers",
        type=int, default=None,
        help="parallel workers"
    )
    parser.add_argument(
        "-n", "--iterations",
        type=int,
        default=None,
        help="override iterations for all targets"
    )
    args = parser.parse_args()
    return run_all(args.paths, args.workers)
