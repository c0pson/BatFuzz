<p align="center">
  <img src="https://raw.githubusercontent.com/c0pson/BatFuzz/main/assets/batfuzz_logo_400.png" alt="BatFuzz logo" width="200">
</p>

# BatFuzz

**Python fuzzing library with genetic, type-hint based input generation.**

Fuzzing is a method for discovering faults in software by providing unexpected
input and monitoring for exceptions. BatFuzz brings it to plain Python with a
single line of code per tested function:

```python
from batfuzz import fuzz

@fuzz
def apply_discount(price: float, percent: int) -> int:
    discounted = price * (100 - min(percent, 100)) / 100
    return round(discounted * 100)
```

```console
$ batfuzz shop.py
[FAIL ] shop.py::apply_discount  1000 execs, 16 gens, coverage 2, 0.03s
        crash   OverflowError: cannot convert float infinity to integer
                at shop.py:6, first in generation 0 (execution 4), hit 80x
                price = -1.7976931348623157e+308
                percent = 0
        crash   ValueError: cannot convert float NaN to integer
                at shop.py:6, first in generation 1 (execution 83), hit 169x
                price = nan
                percent = -9980500419876578269986016496746787526
```

## Why BatFuzz

Python fuzzing libraries represent a relatively narrow field. Existing tools
such as Atheris, PythonFuzz and Frelatage can measure coverage, but they rely
on flipping bits, so their output has to be converted from raw bytes back into
Python objects before a human can use it. Many of them also need special
preparation, custom builds or explicit starting values for every argument.

BatFuzz takes a different approach:

- **Structured inputs from type hints.** Arguments are generated as real
  Python objects (`int`, `str`, `bytes`, ...) based on the function's type
  hints, so every report shows inputs you can paste straight into a test.
- **Genetic input generation.** Inputs evolve over generations through
  selection, crossover and mutation, favoring inputs that reach new code or
  trigger new problems.
- **One decorator, no preparation.** Mark a function with `@fuzz` and point
  `batfuzz` at the file or directory. No harness code and no custom builds.
- **Pure Python, no dependencies.** Only the standard library is used.

## Features

- Coverage-guided fuzzing of lines and branches using `sys.monitoring`, with
  negligible overhead for already covered code.
- Detection of exceptions, warnings, timeouts, exceeded memory limits and
  return values that do not match the return type hint.
- Crash deduplication by exception type and location.
- Mutations biased towards values that commonly break code: integer overflow
  boundaries, `nan`, `inf` and `-0.0`, control and unusual Unicode characters
  (lone surrogates, right-to-left override, case-mapping quirks such as `"ß"`),
  invalid UTF-8 byte sequences, format strings and path traversal.
- User-provided seed inputs for the first generation.
- Every target fuzzed in its own worker process, in parallel.
- Readable terminal report and a detailed log file with the complete inputs
  and the progress of every generation.
- Reproducible runs with a fixed random seed.
- Support for your own data types through custom genes.

## Requirements

- **Python 3.14 or newer.** This is the first version whose `sys.monitoring`
  reports branch coverage through the `BRANCH_LEFT` and `BRANCH_RIGHT` events.
- **Linux** for the memory limit, which uses the `resource` module and the
  `/proc/self/status` file, and Linux or another POSIX system for timeouts,
  which use the `SIGALRM` signal. All other features use only the
  cross-platform standard library, but BatFuzz is tested on Linux only.
- No third-party packages.

## Installation

BatFuzz is published on [PyPI](https://pypi.org/project/batfuzz/):

```console
pip install batfuzz
```

Check which version is installed:

```console
$ batfuzz --version
batfuzz 0.1.1
```

To upgrade to the latest release, run `pip install --upgrade batfuzz`.

For development, install from a clone of the repository:

```console
git clone https://github.com/c0pson/BatFuzz.git
cd BatFuzz
pip install -e .
```

## Usage

### 1. Mark functions with `@fuzz`

```python
from batfuzz import fuzz

@fuzz
def normalize_coupon(code: str) -> str:
    ...

@fuzz(iterations=5000, seeds=[{"data": b"BF\x01\x05hello"}], mem_limit="64M", timeout=0.5)
def decode_packet(data: bytes) -> dict[str, object]:
    ...
```

| Option       | Default | Description                                                                                                                                      |
|--------------|---------|--------------------------------------------------------------------------------------------------------------------------------------------------|
| `iterations` | `1000`  | How many times the function is executed.                                                                                                         |
| `seeds`      | `()`    | Starting inputs for the first generation, each a dict of parameter names to values. Useful when random data rarely passes a check, such as a magic header. |
| `mem_limit`  | `None`  | Memory the function may allocate, in bytes or as a string such as `"64M"` or `"1G"`. Exceeding it is reported as a `memory` finding. Linux only. |
| `timeout`    | `None`  | Maximum time of a single call in seconds. A longer call is interrupted and reported as a `timeout` finding, showing the line where it was interrupted. Linux and other POSIX systems. |
| `check_return` | `True` | Check every return value against the return type hint. A mismatch, such as a `float` returned from a function annotated `-> int`, is reported as a `return` finding. Functions without a return type hint are never checked. |

Every parameter needs a type hint, or a default value which is then always
used. `*args`, `**kwargs` and positional-only parameters are not fuzzed.
Decorated functions keep their exact signature for type checkers, and calling
them normally works exactly as before.

### 2. Run the fuzzer

```console
batfuzz path/to/project            # all @fuzz functions in a directory, recursively
batfuzz app.py other.py            # or in specific files
python -m batfuzz path/to/project  # the same without the console script
```

| Option               | Description                                               |
|----------------------|-----------------------------------------------------------|
| `-n`, `--iterations` | Override the iterations of every target.                  |
| `-w`, `--workers`    | Number of parallel worker processes (default: CPU count). |
| `-s`, `--seed`       | Random seed for a reproducible run.                       |
| `-l`, `--log`        | Path of the log file (default: `batfuzz.log`).            |
| `--no-log`           | Do not write a log file.                                  |
| `-V`, `--version`    | Print the installed BatFuzz version and exit.             |

The exit code is `0` when no problem was found and `1` when a crash, timeout
or invalid return was found or a target could not be fuzzed, so BatFuzz can be used in CI pipelines.

### 3. Read the results

Every target is printed as soon as it finishes:

```console
$ batfuzz examples
BatFuzz - 10 targets, workers: auto
log: batfuzz.log

[ OK  ] examples/buggy_target.py::format_price  1000 execs, 16 gens, coverage 5, 0.04s
[WARN ] examples/buggy_target.py::legacy_tax  1000 execs, 16 gens, coverage 6, 0.05s
        warning DeprecationWarning: legacy tax tables are deprecated
                at examples/buggy_target.py:180, first in generation 0 (execution 8), hit 474x
                amount = -5.135394778751889e+79
                legacy = True
[FAIL ] examples/buggy_target.py::checkout  2000 execs, 32 gens, coverage 7, 0.09s
        crash   struct.error: 'H' format requires 0 <= number <= 65535
                at examples/buggy_target.py:127, first in generation 0 (execution 1), hit 812x
                total = 4.835739785214588e+234
                items = -2147483648
                express = True
[FAIL ] examples/buggy_target.py::print_labels  1000 execs, 16 gens, coverage 8, 0.23s, mem limit 64 MiB
        memory  MemoryError: memory limit exceeded
                at examples/buggy_target.py:202, first in generation 0 (execution 21), hit 81x
                copies = 126
...
Summary: 12 targets, 23300 executions, 10 crashes, 1 timeout, 1 invalid return, 2 warnings
Full details written to batfuzz.log
```

| Status  | Meaning                                                                   |
|---------|---------------------------------------------------------------------------|
| `OK`    | No problems found.                                                        |
| `WARN`  | Only warnings were emitted.                                               |
| `FAIL`  | At least one crash, memory error, timeout or invalid return was found.    |
| `ERROR` | The target could not be fuzzed, for example because of an unsupported type hint. |
| `DIED`  | The worker process died, for example on a segmentation fault.             |

Each unique finding is shown once, with its location, when it was first found,
how many executions triggered it and the input that caused it. The log file
contains the same information with full paths and complete inputs, plus a
table with the coverage and fitness of every generation.

The [examples/buggy_target.py](https://github.com/c0pson/BatFuzz/blob/main/examples/buggy_target.py) file contains a small
online shop with deliberate bugs to try BatFuzz on.

## Supported types

| Type hint   | Generated values include                                                          |
|-------------|-----------------------------------------------------------------------------------|
| `int`       | Boundaries of 8 to 64-bit types, small numbers, very large numbers               |
| `float`     | `nan`, `inf`, `-0.0`, subnormals, the largest float, values across all exponents |
| `complex`   | Purely imaginary numbers, special values in either part                           |
| `bool`      | `True` and `False`                                                                |
| `str`       | ASCII, control characters, Unicode from all planes, known troublesome strings    |
| `bytes`     | Random bytes, invalid UTF-8, byte order marks                                     |
| `bytearray` | The same as `bytes`, as a fresh copy for every call                               |
| `None`      | `None`, mainly as part of `X \| None`                                            |
| `A \| B`    | Values of every member type, see Unions below                                     |

### Unions

A parameter annotated with a union, such as `int | str`, `bytes | None`
(`Optional[bytes]`) or a `type` alias like `type Key = int | str`, is fuzzed
with values of all its member types in the same run. The same works for the
`types` option, for example `@fuzz(types=(int | str, bytes))`.

```python
@fuzz
def lookup(key: int | str, default: bytes | None) -> bytes:
    ...
```

The chosen member type is part of every input and evolves with it, like the
value itself:

- A new input picks a member type at random, so one generation already
  contains values of every type.
- A mutation changes the value within its type, or with 10% probability
  replaces it by a random value of another member type.
- Crossover of two values of the same type combines them (strings are still
  spliced), otherwise the child inherits one of them.
- Minimization simplifies the value but never changes its type, so a bug
  that only strings trigger stays reproduced.

Because inputs of different types compete in the same population, selection
favours the types that reach new code, and nothing is executed once per type,
so unions with several parameters cost no extra executions. Seeds may use
any member type. Every member needs a gene, built-in or custom.

### Return type check

When a function has a return type hint, every value it returns is checked
against it, following the rules of static type checkers: unions and
`Optional`, `Literal`, `type[...]`, `NewType`, type variables, `type` aliases
and the item types of lists, tuples, sets and dicts. An `int` is accepted for
`float`, as in type checkers. Anything that cannot be verified at runtime,
such as non-runtime protocols, iterators or `async` functions, is accepted, so
a correct value is never reported.

```console
[FAIL ] examples/buggy_target.py::items_per_box  1000 execs, 16 gens, coverage 5, 0.06s
        return  InvalidReturnType: expected int, got float (3.5526052585832524e-15)
                at examples/buggy_target.py:232, first in generation 0 (execution 3), hit 571x
                items = 32767
                boxes = 9223372036854775807
```

### Custom types

Any other type can be supported without modifying BatFuzz by subclassing
`Gene` and setting `py_type`. The gene registers itself automatically; define
it in the fuzzed file or a module that file imports.

```python
from dataclasses import dataclass
from datetime import date
from random import Random
from typing import Self

from batfuzz import Gene, fuzz


@dataclass(frozen=True)
class DateGene(Gene[date]):
    py_type = date
    EDGES = (date.min, date.max, date(2024, 2, 29))

    @classmethod
    def random(cls, rng: Random) -> Self:
        if rng.random() < 0.2:
            return cls(rng.choice(cls.EDGES))
        return cls(date.fromordinal(rng.randint(1, date.max.toordinal())))

    def mutate(self, rng: Random) -> Self:
        ordinal = self.value.toordinal() + rng.randint(-31, 31)
        return type(self)(date.fromordinal(min(max(ordinal, 1), date.max.toordinal())))


@fuzz
def days_until_birthday(today: date, birthday: date) -> int:
    next_birthday = birthday.replace(year=today.year)
    if next_birthday < today:
        next_birthday = next_birthday.replace(year=today.year + 1)
    return (next_birthday - today).days
```

Edge values matter: with them, BatFuzz finds both bugs above, a birthday on
29 February and the year 10000 overflow. Uniformly random dates almost never
hit either. Genes can also override `crossover` to combine two parent values,
as the built-in `str` and `bytes` genes do.

## How it works

1. **Discovery.** The given paths are scanned recursively for Python files,
   which are imported under names derived from a hash of their path, so files
   and functions with the same name in different places never collide. Every
   `@fuzz` decorator adds its function to a registry, keyed by file path and
   qualified name.
2. **Isolation.** Every target is fuzzed in its own worker process started
   with `spawn` through a separate single-worker `ProcessPoolExecutor`, so
   targets run in parallel and cannot affect each other: a target that kills
   its process (for example with a segmentation fault) is reported as `DIED`
   and all other targets are still fuzzed. Exceptions raised by the target,
   including `SystemExit` from `sys.exit`, are reported as crashes and
   fuzzing continues.
3. **Genetic algorithm.** The type hints of the target are turned into a
   genome with one gene per parameter. The first generation of 64 genomes
   contains the seeds and random inputs. Every genome is executed once and
   scored, then the next generation is bred by tournament selection,
   crossover and mutation, with a few completely random genomes to keep
   diversity.
4. **Fitness.** While the target runs, `sys.monitoring` reports every line and
   branch reached for the first time. An input scores points for new coverage
   and for crashes, timeouts, invalid returns and warnings not seen before,
   so the population is pushed
   towards unexplored behavior. The best inputs are kept in an archive and
   remain available as parents.
5. **Reporting.** Crashes are deduplicated by exception type and location,
   and the results are printed and logged as soon as each target finishes.

## Limitations and roadmap

BatFuzz is in an early stage of development. Planned features:

- Isolation of every single call of the target.

## About

BatFuzz is developed as the final project of the engineering thesis
*Python Fuzzing Library with Genetic Input Generation*.

### Thesis progress

| Date       | Update                                                                                  |
|------------|-----------------------------------------------------------------------------------------|
| 28.10.2026 | Created first 2nd chapter of the thesis - state of the art                              |
| 04.11.2026 | Created Second 3rd chapter of the thesis - Requirements and tools                       |
| 10.11.2026 | Created Python project skeleton                                                         |
| 19.11.2026 | Created Genes and Genomes                                                               |
| 21.11.2026 | Implemented population with crossover and fitness functions                             |
| 03.12.2026 | Tests and CI                                                                            |
| 09.12.2026 | Added input minimization with custom type support                                       |
| 11.12.2026 | Published version 0.1.1 on PyPI, added the `--version` option                           |

## License

BatFuzz is released under the [MIT License](https://github.com/c0pson/BatFuzz/blob/main/LICENSE).

## Demo

Click the image to watch BatFuzz find crashes, a memory error and a timeout in an example project:

<p align="center">
  <a href="https://github.com/c0pson/BatFuzz/blob/main/assets/demo.mp4">
    <img src="https://raw.githubusercontent.com/c0pson/BatFuzz/main/assets/demo_thumbnail.png" alt="BatFuzz demo: terminal report with crashes, a memory error and a timeout" width="700">
  </a>
</p>
