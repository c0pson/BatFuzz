"""Fitness - measuring how interesting an input is.

The target function is executed under ``sys.monitoring``, which reports
every line and branch of the target's source code reached for the first
time. Each location is disabled right after it is reported, so already
covered code runs at full speed and only new behavior costs anything.

Inputs are scored by novelty - reaching new lines and branches, raising a
crash that was not seen before, or emitting a new warning. Inputs exploring
new behavior get higher scores and become parents of the next generation.
"""

from collections.abc import Callable, Iterable, Mapping
from types import CodeType, TracebackType
from dataclasses import dataclass, field
from typing import Any, Self
from pathlib import Path

import sysconfig
import inspect
import linecache
import traceback
import warnings
import time
import sys
import os

from batfuzz.limits import TargetTimeout, time_limit
from batfuzz.typecheck import describe_hint, describe_value, matches

_monitoring = sys.monitoring
_EVENTS = (
    _monitoring.events.LINE
    | _monitoring.events.BRANCH_LEFT
    | _monitoring.events.BRANCH_RIGHT
)
_TOOL_IDS = (_monitoring.COVERAGE_ID, 3, 4)
"""Tool ids tried in order, skipping the ones already used by other tools."""


def _default_excluded() -> list[Path]:
    """Return directories whose code is not measured by default.

    These are the standard library, installed third-party packages and the
    BatFuzz package itself, so coverage reflects only the user's code.

    Returns:
        list[Path]: Resolved directory paths.
    """
    paths = sysconfig.get_paths()
    dirs = {paths[key] for key in ("stdlib", "platstdlib", "purelib", "platlib") if key in paths}
    dirs.add(str(Path(__file__).parent))
    return [Path(d).resolve() for d in dirs]


_PACKAGE_DIR = Path(__file__).resolve().parent
"""Directory of the BatFuzz package, whose frames are skipped in crash locations."""


def _def_line(file: str, first_line: int) -> int:
    """Find the ``def`` line of a function whose code starts at ``first_line``.

    For a decorated function, ``co_firstlineno`` points at the first
    decorator, so the source is scanned forward for the ``def`` keyword.

    Args:
        file: The source file of the function.
        first_line: The ``co_firstlineno`` of the function's code.

    Returns:
        int: The line of ``def`` or ``async def``, or ``first_line`` if the
        source is not available or no such line follows within 50 lines.
    """
    for line in range(first_line, first_line + 50):
        text = linecache.getline(file, line).lstrip()
        if not text:
            break
        if text.startswith(("def ", "async def ")):
            return line
    return first_line


@dataclass(frozen=True)
class Crash:
    """An exception raised by the target function, or a limit it exceeded.

    Attributes:
        exc_type: Name of the exception class, prefixed with its module
            unless it is a built-in exception, or ``"Timeout"``.
        message: The exception message.
        file: File of the innermost frame where the exception was raised.
        line: Line of the innermost frame where the exception was raised.
        kind: ``"crash"`` for an ordinary exception, ``"memory"`` for a
            ``MemoryError``, ``"timeout"`` for an exceeded time limit and
            ``"return"`` for a return value not matching the return type hint.
    """
    exc_type: str
    message: str
    file: str
    line: int
    kind: str = "crash"

    @property
    def signature(self) -> tuple[str, str, str, int]:
        """Identity of the crash used for deduplication.

        Two crashes of the same kind and exception type raised at the same
        location are considered the same bug, regardless of their messages.
        All timeouts of a target are considered the same, because a hanging
        loop is interrupted at a different line every time.

        Returns:
            tuple[str, str, str, int]: The kind, exception type, file and
            line, with an empty file and line ``0`` for timeouts.
        """
        if self.kind == "timeout":
            return (self.kind, self.exc_type, "", 0)
        return (self.kind, self.exc_type, self.file, self.line)

    @classmethod
    def from_exception(cls, exc: BaseException) -> Self:
        """Describe a caught exception.

        The location is taken from the innermost frame of the traceback that
        does not belong to BatFuzz itself, which for a timeout is the line
        the target was executing when it was interrupted. ``TargetTimeout``
        becomes kind ``"timeout"`` named ``"Timeout"``, and ``MemoryError``
        becomes kind ``"memory"`` with the message ``"memory limit exceeded"``
        when it has none. An exception whose ``__str__`` itself fails gets the
        message ``"<unprintable>"`` instead of crashing the fuzzer.

        Args:
            exc: The exception raised by the target.

        Returns:
            Self: The crash description.
        """
        tp = type(exc)
        name = tp.__qualname__ if tp.__module__ == "builtins" else f"{tp.__module__}.{tp.__qualname__}"
        try:
            message = str(exc)
        except Exception:
            message = "<unprintable>"
        kind = "crash"
        if isinstance(exc, TargetTimeout):
            name, kind = "Timeout", "timeout"
        elif isinstance(exc, MemoryError):
            kind = "memory"
            message = message or "memory limit exceeded"
        frames = [
            frame for frame in traceback.extract_tb(exc.__traceback__)
            if not Path(frame.filename).resolve().is_relative_to(_PACKAGE_DIR)
        ]
        if frames:
            return cls(name, message, frames[-1].filename, frames[-1].lineno or 0, kind)
        return cls(name, message, "<unknown>", 0, kind)

    @classmethod
    def invalid_return(cls, func: Callable[..., Any], hint: object, value: object) -> Self:
        """Describe a return value that does not match the return type hint.

        The crash is named ``"InvalidReturnType"`` and located at the ``def``
        line of the target, so all invalid returns of a target are reported
        as one finding showing the first offending value.

        Args:
            func: The target function.
            hint: The return type hint of the target.
            value: The value the target returned.

        Returns:
            Self: The crash description.
        """
        code = getattr(inspect.unwrap(func), "__code__", None)
        file = code.co_filename if code is not None else "<unknown>"
        line = _def_line(file, code.co_firstlineno) if code is not None else 0
        message = f"expected {describe_hint(hint)}, got {describe_value(value)}"
        return cls("InvalidReturnType", message, file, line, "return")


@dataclass(frozen=True)
class EmittedWarning:
    """A warning emitted by the target function.

    Attributes:
        category: Name of the warning class, for example ``"DeprecationWarning"``.
        message: The warning message.
        file: File the warning is attributed to.
        line: Line the warning is attributed to.
    """
    category: str
    message: str
    file: str
    line: int

    @property
    def signature(self) -> tuple[str, str, int]:
        """Identity of the warning used for deduplication.

        Two warnings of the same category attributed to the same location
        are considered the same, regardless of their messages.

        Returns:
            tuple[str, str, int]: The warning category, file and line.
        """
        return (self.category, self.file, self.line)

    @classmethod
    def from_message(cls, record: warnings.WarningMessage) -> Self:
        """Describe a warning captured by ``warnings.catch_warnings``.

        Args:
            record: The captured warning.

        Returns:
            Self: The warning description.
        """
        return cls(record.category.__name__, str(record.message), record.filename, record.lineno)


@dataclass(frozen=True)
class Execution:
    """Result of a single call of the target function.

    Attributes:
        new_coverage: Number of lines and branches reached for the first time
            during this call.
        duration: Wall-clock duration of the call in seconds.
        crash: The exception raised by the target, or ``None`` if it returned.
        warnings: Warnings emitted during the call.
    """
    new_coverage: int
    duration: float
    crash: Crash | None = None
    warnings: tuple[EmittedWarning, ...] = ()


class CoverageTracer:
    """Line and branch coverage collector built on ``sys.monitoring``.

    Events are only enabled inside a ``with`` block, so code of the fuzzer
    itself is never measured. Every location is reported once and then
    disabled, so ``new_coverage`` after a block is the number of lines and
    branches never reached before. Code in excluded directories and code
    without a real source file is ignored.

    The tracer holds one of the global monitoring tool ids until ``close``
    is called, so one tracer should be created per fuzzing session and
    closed afterwards, for example with ``contextlib.closing``.

    Attributes:
        covered: All locations reached so far. Lines are stored as
            ``(code, -1, line)`` and branches as ``(code, source, target)``
            instruction offsets.
    """

    def __init__(self, exclude: Iterable[str | os.PathLike[str]] | None = None) -> None:
        """Acquire a monitoring tool id and register the callbacks.

        All previously disabled locations are re-enabled, so a tracer created
        in a reused worker process measures coverage from scratch.

        Args:
            exclude: Directories whose code is not measured. Defaults to the
                standard library, installed packages and BatFuzz itself.

        Raises:
            RuntimeError: If all candidate tool ids are already in use.
        """
        self.covered: set[tuple[CodeType, int, int]] = set()
        self._new = 0
        self._tracked: dict[str, bool] = {}
        dirs = _default_excluded() if exclude is None else [Path(d).resolve() for d in exclude]
        self._excluded = tuple(dirs)
        self._tool = self._acquire_tool_id()
        events = _monitoring.events
        _monitoring.register_callback(self._tool, events.LINE, self._on_line)
        _monitoring.register_callback(self._tool, events.BRANCH_LEFT, self._on_branch)
        _monitoring.register_callback(self._tool, events.BRANCH_RIGHT, self._on_branch)
        _monitoring.restart_events()

    @staticmethod
    def _acquire_tool_id() -> int:
        """Claim the first free tool id from ``_TOOL_IDS``.

        Returns:
            int: The claimed tool id.

        Raises:
            RuntimeError: If every candidate id is used by another tool, for
                example a debugger or coverage.py.
        """
        for tool in _TOOL_IDS:
            if _monitoring.get_tool(tool) is None:
                _monitoring.use_tool_id(tool, "batfuzz")
                return tool
        raise RuntimeError("no free sys.monitoring tool id available for coverage")

    @property
    def new_coverage(self) -> int:
        """Number of locations reached for the first time in the last block.

        Returns:
            int: Count of new lines and branches.
        """
        return self._new

    def _is_tracked(self, filename: str) -> bool:
        """Decide whether code from a file is measured.

        Pseudo-files such as ``<string>`` or ``<frozen ...>`` and files inside
        excluded directories are not measured. Results are cached per file
        name.

        Args:
            filename: The ``co_filename`` of a code object.

        Returns:
            bool: ``True`` if coverage of this file is collected.
        """
        tracked = self._tracked.get(filename)
        if tracked is None:
            if filename.startswith("<"):
                tracked = False
            else:
                path = Path(filename).resolve()
                tracked = not any(path.is_relative_to(d) for d in self._excluded)
            self._tracked[filename] = tracked
        return tracked

    def _on_line(self, code: CodeType, line: int) -> object:
        """Record a line reached for the first time.

        Args:
            code: The code object being executed.
            line: The line number reached.

        Returns:
            object: ``sys.monitoring.DISABLE`` to never report this line again.
        """
        if self._is_tracked(code.co_filename):
            self.covered.add((code, -1, line))
            self._new += 1
        return _monitoring.DISABLE

    def _on_branch(self, code: CodeType, source: int, target: int) -> object:
        """Record a branch direction taken for the first time.

        Args:
            code: The code object being executed.
            source: Instruction offset of the branch.
            target: Instruction offset the branch jumped to.

        Returns:
            object: ``sys.monitoring.DISABLE`` to never report this branch
            direction again.
        """
        if self._is_tracked(code.co_filename):
            self.covered.add((code, source, target))
            self._new += 1
        return _monitoring.DISABLE

    def __enter__(self) -> Self:
        """Reset the new coverage counter and start monitoring.

        Returns:
            Self: The tracer.
        """
        self._new = 0
        _monitoring.set_events(self._tool, _EVENTS)
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> None:
        """Stop monitoring. Exceptions are not suppressed.

        Args:
            exc_type: Type of the exception leaving the block, if any.
            exc: The exception leaving the block, if any.
            tb: Traceback of the exception leaving the block, if any.
        """
        _monitoring.set_events(self._tool, 0)

    def close(self) -> None:
        """Stop monitoring and release the tool id. Safe to call repeatedly."""
        if _monitoring.get_tool(self._tool) == "batfuzz":
            _monitoring.set_events(self._tool, 0)
            _monitoring.free_tool_id(self._tool)


def _safe_matches(value: object, hint: object) -> bool:
    """Check a return value with ``matches``, never failing the fuzzer.

    Values that break the check itself, for example self-referencing
    containers exceeding the recursion limit or objects whose ``__eq__`` or
    ``__iter__`` raise, are accepted.

    Args:
        value: The value returned by the target.
        hint: The return type hint of the target.

    Returns:
        bool: The result of ``matches``, or ``True`` if the check failed.
    """
    try:
        return matches(value, hint)
    except Exception:
        return True


def execute(func: Callable[..., Any], arguments: Mapping[str, Any], tracer: CoverageTracer, timeout: float | None = None, returns: object | None = None) -> Execution:
    """Call the target function once and record what happened.

    The call is measured by ``tracer`` and interrupted after ``timeout``
    seconds. Every exception raised by the target, including ``SystemExit``
    from ``sys.exit`` and other ``BaseException`` subclasses, and an
    exceeded time limit are caught and described as a ``Crash``, so a
    target cannot end the fuzzing session. Only ``KeyboardInterrupt``
    propagates, so the user can still stop the fuzzer. If the
    call returns normally and ``returns`` is given, the return value is
    checked with ``matches`` and an invalid one is described as a ``Crash``
    of kind ``"return"``. The check is not included in the duration. All
    warnings are recorded, including ones that would normally be shown only
    once.

    Args:
        func: The target function.
        arguments: Keyword arguments for the call, see ``Genome.arguments``.
        tracer: The coverage tracer of the current fuzzing session.
        timeout: Maximum execution time in seconds, or ``None`` for no limit.
        returns: The return type hint to check, see ``return_type_of``, or
            ``None`` to skip the check.

    Returns:
        Execution: Coverage, duration, crash and warnings of the call.
    """
    crash = None
    result: object = None
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        start = time.perf_counter()
        with tracer:
            try:
                with time_limit(timeout):
                    result = func(**arguments)
            except KeyboardInterrupt:
                raise
            except BaseException as exc:
                crash = Crash.from_exception(exc)
        duration = time.perf_counter() - start
        if crash is None and returns is not None and not _safe_matches(result, returns):
            crash = Crash.invalid_return(func, returns, result)
    return Execution(
        new_coverage=tracer.new_coverage,
        duration=duration,
        crash=crash,
        warnings=tuple(EmittedWarning.from_message(w) for w in caught),
    )


@dataclass
class Fitness:
    """Fitness function.

    Remembers every crash signature and warning seen during the session.
    Scores must therefore be computed exactly once per execution, in the
    order the executions happened: only the first input triggering a crash
    or warning gets the bonus for it.

    Attributes:
        coverage_weight: Score for every newly reached line or branch.
        new_crash_weight: Score for a crash with an unseen signature.
        new_warning_weight: Score for every unseen warning.
        seen_crashes: Signatures of all crashes scored so far.
        seen_warnings: Signatures of all warnings scored so far.
    """
    coverage_weight: float = 1.0
    new_crash_weight: float = 100.0
    new_warning_weight: float = 10.0
    seen_crashes: set[tuple[str, str, str, int]] = field(default_factory=set)
    seen_warnings: set[tuple[str, str, int]] = field(default_factory=set)

    def score(self, execution: Execution) -> float:
        """Score an execution and remember its crash and warnings.

        The score is the sum of ``coverage_weight`` for every new coverage
        location, ``new_crash_weight`` if the crash signature was not seen
        before, and ``new_warning_weight`` for every warning whose signature
        was not seen before.
        An input that behaves exactly like an earlier one scores ``0``.

        Args:
            execution: The result of calling the target with the input.

        Returns:
            float: The fitness of the input, never negative.
        """
        score = self.coverage_weight * execution.new_coverage
        if execution.crash is not None and execution.crash.signature not in self.seen_crashes:
            self.seen_crashes.add(execution.crash.signature)
            score += self.new_crash_weight
        for warning in execution.warnings:
            if warning.signature not in self.seen_warnings:
                self.seen_warnings.add(warning.signature)
                score += self.new_warning_weight
        return score
