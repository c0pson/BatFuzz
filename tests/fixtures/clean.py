"""A target file without bugs, fuzzed through the command line."""

from batfuzz import fuzz


@fuzz(iterations=200)
def add(a: int, b: int) -> int:
    """Add two integers.

    Args:
        a: The first integer.
        b: The second integer.

    Returns:
        int: The sum.
    """
    return a + b
