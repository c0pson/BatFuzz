"""A target that kills its worker process with a segmentation fault."""

import ctypes

from batfuzz import fuzz


@fuzz(iterations=10)
def dereference_null(x: int) -> None:
    """Read memory at address zero, crashing the interpreter.

    Args:
        x: Unused.
    """
    ctypes.string_at(0)
