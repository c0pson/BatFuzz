"""BatFuzz - a Python fuzzing library with genetic input generation.

Decorate a function with ``@fuzz`` and run ``batfuzz <path>`` to evolve
inputs, based on its type hints, that crash it or make it emit warnings.
"""

from batfuzz.genes import Gene
from batfuzz.registry import fuzz

__all__ = ["Gene", "fuzz"]
