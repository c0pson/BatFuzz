"""A target that calls ``sys.exit`` for some inputs."""

import sys

from batfuzz import fuzz


@fuzz(iterations=300)
def exit_on_negative(x: int) -> None:
    """Exit the interpreter for negative inputs and fail for large ones.

    Args:
        x: The checked integer.

    Raises:
        SystemExit: If ``x`` is negative.
        ValueError: If ``x`` is larger than 1000.
    """
    if x < 0:
        sys.exit(1)
    if x > 1000:
        raise ValueError("too big")
