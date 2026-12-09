"""Shared helpers of the BatFuzz test suite."""

from collections.abc import Callable
from pathlib import Path
from typing import Any
import inspect

import pytest

from batfuzz.fuzzer import FuzzReport, fuzz_target
from batfuzz.registry import TargetFunc, _registry

SEEDS = (0, 1, 2)
"""Random seeds every detection test runs with, so no result depends on one lucky seed."""


def target_of(func: Callable[..., Any]) -> TargetFunc:
    """Return the registry entry of a function decorated with ``@fuzz``.

    Args:
        func: The decorated function, as imported from its module.

    Returns:
        TargetFunc: The metadata registered for the function.
    """
    original = inspect.unwrap(func)
    return _registry[(str(Path(inspect.getfile(original)).resolve()), original.__qualname__)]


def run(func: Callable[..., Any], seed: int = 0, iterations: int | None = None) -> FuzzReport:
    """Fuzz a decorated function in the current process with a fixed seed.

    Args:
        func: The decorated function.
        seed: Seed of the random number generator.
        iterations: Number of executions overriding the decorator, or
            ``None`` to keep it.

    Returns:
        FuzzReport: The results of fuzzing the function.
    """
    return fuzz_target(target_of(func), iterations, rng_seed=seed)


@pytest.fixture(params=SEEDS, ids=lambda seed: f"seed{seed}")
def seed(request: pytest.FixtureRequest) -> int:
    """Provide every seed of ``SEEDS`` in turn.

    Args:
        request: The pytest request holding the current parameter.

    Returns:
        int: The random seed for the test.
    """
    return request.param
