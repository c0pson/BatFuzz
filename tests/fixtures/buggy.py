"""A target file with a crash and a warning, fuzzed through the command line."""

import warnings

from batfuzz import fuzz


@fuzz(iterations=300)
def parse_age(text: str) -> int:
    """Parse an age, failing for anything that is not a number.

    Args:
        text: The text to parse.

    Returns:
        int: The parsed age.

    Raises:
        ValueError: If ``text`` is not an integer.
    """
    return int(text)


@fuzz(iterations=300)
def legacy(flag: bool) -> None:
    """Warn whenever the legacy mode is used.

    Args:
        flag: Whether the legacy mode is used.
    """
    if flag:
        warnings.warn("legacy mode", DeprecationWarning)
