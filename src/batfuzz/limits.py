"""Resource limits applied to fuzzed targets.

The memory limit uses the ``RLIMIT_AS`` resource limit of Linux, which caps
the virtual address space of the worker process. Allocations exceeding it
fail immediately with ``MemoryError``, so a memory-hungry input is reported
like any other bug instead of the operating system killing the worker.

The timeout uses a ``SIGALRM`` interval timer. When it expires, the signal
handler raises ``TargetTimeout`` inside the running target, interrupting it
at the line it is currently executing, so a hanging input is reported
without killing the worker either.
"""

from collections.abc import Generator
from contextlib import contextmanager
from types import FrameType
import math
import re


class TargetTimeout(BaseException):
    """Raised inside the target when its execution time limit expires.

    Derived from ``BaseException`` rather than ``Exception``, so that a
    target catching ``Exception`` cannot accidentally swallow the timeout
    and keep running.

    Attributes:
        seconds: The time limit that was exceeded.
    """

    def __init__(self, seconds: float) -> None:
        """Create the exception.

        Args:
            seconds: The time limit that was exceeded.
        """
        super().__init__(f"execution exceeded the time limit of {seconds:g} s")
        self.seconds = seconds


def check_timeout(value: float | None) -> float | None:
    """Validate a time limit given in the ``@fuzz`` decorator.

    Args:
        value: The time limit in seconds, or ``None`` for no limit.

    Returns:
        float | None: The time limit as a ``float``, or ``None``.

    Raises:
        TypeError: If ``value`` is not a number.
        ValueError: If ``value`` is not a positive finite number.
    """
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise TypeError(f"timeout must be a number of seconds, got {type(value).__name__}")
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"timeout must be a positive number of seconds, got {value!r}")
    return float(value)


@contextmanager
def time_limit(seconds: float | None) -> Generator[None]:
    """Interrupt the code inside the ``with`` block after a time limit.

    A ``SIGALRM`` handler is installed and a one-shot real-time timer is
    started. If the block is still running when it expires, ``TargetTimeout``
    is raised at the line currently executing. The timer is stopped and the
    previous handler restored when the block ends. ``None`` applies no limit.

    The handler can only run between Python bytecode instructions, so a
    single long call into C code (for example a catastrophic regular
    expression) is interrupted only after that call returns. The block must
    run in the main thread, and the target must not use ``SIGALRM`` itself.

    Args:
        seconds: The time limit in seconds, or ``None``.

    Yields:
        None: Control to the ``with`` block while the timer is running.

    Raises:
        TargetTimeout: If the block runs longer than ``seconds``.
        RuntimeError: If ``seconds`` is given on a platform without
            ``SIGALRM`` (Windows).
    """
    if seconds is None:
        yield
        return
    import signal
    if not hasattr(signal, "setitimer"):
        raise RuntimeError("timeout is only supported on Linux and other POSIX systems")

    def expire(signum: int, frame: FrameType | None) -> None:
        """Raise the timeout inside the interrupted code.

        Args:
            signum: The signal number, always ``SIGALRM``.
            frame: The frame that was executing, unused.

        Raises:
            TargetTimeout: Always.
        """
        raise TargetTimeout(seconds)

    previous = signal.signal(signal.SIGALRM, expire)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)

_UNITS = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}
"""Multipliers of size suffixes. All units are binary (``1K == 1024``)."""

_SIZE = re.compile(r"(\d+(?:\.\d+)?)\s*([KMGT]?)(?:I?B)?", re.IGNORECASE)
"""A number followed by an optional unit, such as ``512M``, ``1.5GiB`` or ``100kb``."""


def parse_size(value: int | str) -> int:
    """Convert a memory size to bytes.

    Integers are taken as a number of bytes. Strings consist of a number and
    an optional unit ``K``, ``M``, ``G`` or ``T``, optionally followed by
    ``B`` or ``iB``, case-insensitive. All units are powers of 1024, so
    ``"512M"``, ``"512MB"`` and ``"512MiB"`` all mean 512 MiB.

    Args:
        value: The size, for example ``67108864``, ``"64M"`` or ``"1.5G"``.

    Returns:
        int: The size in bytes.

    Raises:
        TypeError: If ``value`` is neither an ``int`` nor a ``str``.
        ValueError: If the string cannot be parsed or the size is not positive.
    """
    if isinstance(value, bool) or not isinstance(value, int | str):
        raise TypeError(f"memory size must be an int or a str, got {type(value).__name__}")
    if isinstance(value, int):
        size = value
    else:
        match = _SIZE.fullmatch(value.strip())
        if match is None:
            raise ValueError(f"invalid memory size {value!r}, expected for example '512M' or '1G'")
        size = int(float(match[1]) * _UNITS[match[2].upper()])
    if size <= 0:
        raise ValueError(f"memory size must be positive, got {value!r}")
    return size


def format_size(size: int) -> str:
    """Format a number of bytes in the largest fitting binary unit.

    Args:
        size: The size in bytes.

    Returns:
        str: For example ``"64 MiB"`` or ``"1.5 GiB"``.
    """
    value = float(size)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024:
            return f"{value:g} {unit}"
        value /= 1024
    return f"{value:g} TiB"


def _address_space() -> int:
    """Return the current virtual memory size of this process.

    Read from the ``VmSize`` line of ``/proc/self/status``.

    Returns:
        int: The virtual memory size in bytes.

    Raises:
        RuntimeError: If ``/proc/self/status`` has no ``VmSize`` line.
    """
    with open("/proc/self/status", encoding="ascii") as status:
        for line in status:
            if line.startswith("VmSize:"):
                return int(line.split()[1]) * 1024
    raise RuntimeError("cannot read VmSize from /proc/self/status")


@contextmanager
def memory_limit(size: int | None) -> Generator[None]:
    """Limit the memory available to the code inside the ``with`` block.

    The limit is relative: the target may allocate ``size`` bytes on top of
    what the process already uses when the block is entered, so the memory
    of the interpreter and the fuzzer itself does not count against it. The
    hard limit of the process is never exceeded or changed, and the previous
    soft limit is restored when the block ends, so a reused worker process
    starts its next target without a limit. ``None`` applies no limit.

    Args:
        size: The memory the target may use, in bytes, or ``None``.

    Yields:
        None: Control to the ``with`` block while the limit is active.

    Raises:
        RuntimeError: If ``size`` is given on a platform without the
            ``resource`` module or ``/proc`` file system (anything but Linux).
    """
    if size is None:
        yield
        return
    try:
        import resource
    except ImportError:
        raise RuntimeError("mem_limit is only supported on Linux") from None
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    limit = _address_space() + size
    if hard != resource.RLIM_INFINITY:
        limit = min(limit, hard)
    resource.setrlimit(resource.RLIMIT_AS, (limit, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_AS, (soft, hard))
