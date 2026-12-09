"""One of two files with the same name and a function of the same name."""

from batfuzz import fuzz


@fuzz(iterations=100)
def target(x: int) -> None:
    """Fail for every input, naming the directory of this file.

    Args:
        x: Any integer.

    Raises:
        RuntimeError: Always.
    """
    raise RuntimeError("from dup_b")
