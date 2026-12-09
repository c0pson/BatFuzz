"""Reporting - presenting fuzzing results in the terminal and in a log file.

``Console`` prints a short, colored overview of every target as soon as it
is finished. ``LogFile`` writes the full details, including complete inputs
and the progress of every generation, to a plain text file.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import IO, Self
from pathlib import Path
import sys
import os

from batfuzz.fuzzer import Finding, FuzzReport
from batfuzz.limits import format_size

_STYLES = {
    "bold": "1",
    "dim": "2",
    "red": "31",
    "green": "32",
    "yellow": "33",
    "blue": "34",
    "magenta": "35",
}
"""ANSI color codes of the styles used by ``Console``."""

_STATUS_STYLE = {
    "OK": "green",
    "WARN": "yellow",
    "FAIL": "red",
    "ERROR": "magenta",
    "DIED": "magenta",
}
"""Style of every target status."""

_MAX_ARG_LEN = 100
"""Maximum length of an argument ``repr`` shown in the terminal."""


def short_path(file: str) -> str:
    """Return a path relative to the working directory when it is inside it.

    Args:
        file: An absolute or relative file path.

    Returns:
        str: The relative path, or ``file`` unchanged if it lies outside the
        working directory or is not a real path.
    """
    try:
        rel = os.path.relpath(file)
    except ValueError:
        return file
    return file if rel.startswith("..") else rel


def status_of(report: FuzzReport) -> str:
    """Classify a finished target.

    Args:
        report: The report of the target.

    Returns:
        str: ``"FAIL"`` if a crash, memory error, timeout or invalid return
        was found,
        ``"WARN"`` if only warnings were found, and ``"OK"`` otherwise.
    """
    if report.failures:
        return "FAIL"
    if report.warnings:
        return "WARN"
    return "OK"


def _plural(count: int, word: str) -> str:
    """Format a count with a correctly pluralised word.

    Args:
        count: The number of items.
        word: The singular form of the word.

    Returns:
        str: For example ``"1 crash"`` or ``"3 crashes"``.
    """
    if count == 1:
        return f"1 {word}"
    suffix = "es" if word.endswith(("s", "sh", "ch")) else "s"
    return f"{count} {word}{suffix}"


def _clip(text: str, limit: int = _MAX_ARG_LEN) -> str:
    """Shorten text to a maximum length.

    Args:
        text: The text to shorten.
        limit: Maximum length of the result.

    Returns:
        str: ``text`` itself, or its beginning followed by ``"..."`` and the
        number of characters left out.
    """
    if len(text) <= limit:
        return text
    return f"{text[:limit]}... (+{len(text) - limit} chars)"


@dataclass
class Summary:
    """Totals over all targets of a run.

    Attributes:
        targets: Number of targets that finished or failed.
        crashes: Number of unique crashes, including memory errors.
        timeouts: Number of targets that exceeded their time limit.
        invalid_returns: Number of targets that returned a value not
            matching their return type hint.
        warnings: Number of unique warnings.
        errors: Number of targets that could not be fuzzed or whose worker
            process died.
        executions: Total number of executions.
    """
    targets: int = 0
    crashes: int = 0
    timeouts: int = 0
    invalid_returns: int = 0
    warnings: int = 0
    errors: int = 0
    executions: int = 0

    def add(self, report: FuzzReport) -> None:
        """Add the results of a finished target.

        Args:
            report: The report of the target.
        """
        self.targets += 1
        self.crashes += len(report.crashes)
        self.timeouts += len(report.timeouts)
        self.invalid_returns += len(report.invalid_returns)
        self.warnings += len(report.warnings)
        self.executions += report.executions

    def add_error(self) -> None:
        """Count a target that could not be fuzzed."""
        self.targets += 1
        self.errors += 1


class Console:
    """Terminal output of a fuzzing run.

    Colors are used only when the stream is a terminal and the ``NO_COLOR``
    environment variable is not set.
    """

    def __init__(self, stream: IO[str] | None = None, color: bool | None = None) -> None:
        """Create the console.

        Args:
            stream: Where to print. Defaults to ``sys.stdout``.
            color: Force colors on or off. ``None`` detects it automatically.
        """
        self.stream = stream or sys.stdout
        if color is None:
            color = self.stream.isatty() and "NO_COLOR" not in os.environ
        self.color = color

    def _paint(self, text: str, *styles: str) -> str:
        """Wrap text in ANSI color codes when colors are enabled.

        Args:
            text: The text to color.
            *styles: Names of styles from ``_STYLES``.

        Returns:
            str: The colored text, or ``text`` unchanged without colors.
        """
        if not self.color or not styles:
            return text
        codes = ";".join(_STYLES[s] for s in styles)
        return f"\033[{codes}m{text}\033[0m"

    def _print(self, text: str = "") -> None:
        """Print a line and flush, so progress is visible immediately.

        Args:
            text: The line to print.
        """
        print(text, file=self.stream, flush=True)

    def header(self, targets: int, workers: int | None, log_path: Path | None) -> None:
        """Print the start of a run.

        Args:
            targets: Number of discovered targets.
            workers: Number of worker processes, ``None`` for the default.
            log_path: Path of the log file, or ``None`` without a log.
        """
        workers_text = "auto" if workers is None else str(workers)
        self._print(self._paint("BatFuzz", "bold") + f" - {_plural(targets, 'target')}, workers: {workers_text}")
        if log_path is not None:
            self._print(self._paint(f"log: {log_path}", "dim"))
        self._print()

    def _status(self, status: str) -> str:
        """Format a status as a fixed-width colored tag.

        Args:
            status: One of the keys of ``_STATUS_STYLE``.

        Returns:
            str: For example ``"[FAIL] "``.
        """
        return self._paint(f"[{status:^5}]", _STATUS_STYLE[status], "bold")

    def report(self, report: FuzzReport) -> None:
        """Print the overview of a finished target.

        Shows the status, statistics and, for every finding, its message,
        location, when it was first found and the input that triggers it,
        minimized if possible.

        Args:
            report: The report of the target.
        """
        name = self._paint(f"{short_path(report.file)}::{report.qualname}", "bold")
        limit = "" if report.mem_limit is None else f", mem limit {format_size(report.mem_limit)}"
        if report.timeout is not None:
            limit += f", timeout {report.timeout:g}s"
        stats = self._paint(
            f"{report.executions} execs, {len(report.history)} gens, "
            f"coverage {report.coverage}, {report.duration:.2f}s{limit}",
            "dim",
        )
        self._print(f"{self._status(status_of(report))} {name}  {stats}")
        for finding in report.findings:
            self._finding(finding)

    def _finding(self, finding: Finding) -> None:
        """Print a single finding below its target.

        Args:
            finding: The crash, memory error, timeout, invalid return or
                warning to print.
        """
        style = "yellow" if finding.kind == "warning" else "red"
        title = self._paint(f"{finding.kind:<7}", style, "bold")
        self._print(f"        {title} {finding.category}: {_clip(finding.message)}")
        where = (
            f"at {short_path(finding.file)}:{finding.line}, first in generation "
            f"{finding.generation} (execution {finding.execution}), hit {finding.count}x"
        )
        if finding.original is not None:
            where += ", input minimized"
        self._print(f"                {self._paint(where, 'dim')}")
        for name, value in finding.arguments.items():
            self._print(f"                {self._paint(name, 'blue')} = {_clip(value)}")

    def error(self, status: str, file: str, qualname: str, message: str) -> None:
        """Print a target that could not be fuzzed.

        Args:
            status: ``"ERROR"`` for a failure in the fuzzer setup, ``"DIED"``
                for a worker process that died.
            file: Path of the file containing the target.
            qualname: Qualified name of the target.
            message: Description of the problem.
        """
        name = self._paint(f"{short_path(file)}::{qualname}", "bold")
        self._print(f"{self._status(status)} {name}")
        self._print(f"        {message}")

    def summary(self, summary: Summary, log_path: Path | None) -> None:
        """Print the totals of the run.

        Args:
            summary: Totals over all targets.
            log_path: Path of the log file, or ``None`` without a log.
        """
        self._print()
        parts = [
            _plural(summary.targets, "target"),
            _plural(summary.executions, "execution"),
            self._paint(_plural(summary.crashes, "crash"), "red" if summary.crashes else "green"),
            self._paint(_plural(summary.warnings, "warning"), "yellow" if summary.warnings else "green"),
        ]
        if summary.invalid_returns:
            parts.insert(3, self._paint(_plural(summary.invalid_returns, "invalid return"), "red"))
        if summary.timeouts:
            parts.insert(3, self._paint(_plural(summary.timeouts, "timeout"), "red"))
        if summary.errors:
            parts.append(self._paint(_plural(summary.errors, "error"), "magenta"))
        self._print(self._paint("Summary: ", "bold") + ", ".join(parts))
        if log_path is not None:
            self._print(self._paint(f"Full details written to {log_path}", "dim"))


class LogFile:
    """Detailed plain text log of a fuzzing run.

    Every target is written as soon as it finishes and the file is flushed,
    so the log stays useful even if the run is interrupted. Unlike the
    console, inputs are never shortened.
    """

    def __init__(self, path: Path) -> None:
        """Open the log file, replacing any previous content.

        Missing parent directories are created.

        Args:
            path: Where to write the log.
        """
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self._file = path.open("w", encoding="utf-8")

    def __enter__(self) -> Self:
        """Return the log for use in a ``with`` block.

        Returns:
            Self: The log.
        """
        return self

    def __exit__(self, *exc_info: object) -> None:
        """Close the log file when leaving a ``with`` block.

        Args:
            *exc_info: Exception information, ignored.
        """
        self.close()

    def _write(self, text: str = "") -> None:
        """Write a line and flush it to disk.

        Args:
            text: The line to write.
        """
        self._file.write(text + "\n")
        self._file.flush()

    def header(self, paths: list[str], workers: int | None, iterations: int | None, seed: int | None) -> None:
        """Write the start of a run with its settings.

        Args:
            paths: Paths given on the command line.
            workers: Number of worker processes, ``None`` for the default.
            iterations: Iteration override, ``None`` if targets use their own.
            seed: Random seed, ``None`` if the run is not reproducible.
        """
        self._write(f"==== BatFuzz run {datetime.now():%Y-%m-%d %H:%M:%S} ====")
        self._write(f"paths:      {' '.join(paths)}")
        self._write(f"workers:    {'auto' if workers is None else workers}")
        self._write(f"iterations: {'per target' if iterations is None else iterations}")
        self._write(f"seed:       {'random' if seed is None else seed}")
        self._write()

    def report(self, report: FuzzReport) -> None:
        """Write the full results of a finished target.

        Includes statistics, every finding with its complete input (and the
        original input when it was minimized), and a table with the progress
        of every generation.

        Args:
            report: The report of the target.
        """
        self._write(f"---- {short_path(report.file)}::{report.qualname} ----")
        self._write(
            f"status: {status_of(report)}  executions: {report.executions}  "
            f"generations: {len(report.history)}  coverage: {report.coverage}  "
            f"duration: {report.duration:.3f}s"
        )
        if report.mem_limit is not None:
            self._write(f"memory limit: {format_size(report.mem_limit)}")
        if report.timeout is not None:
            self._write(f"time limit:   {report.timeout:g}s")
        if report.returns is not None:
            self._write(f"return type:  {report.returns}")
        if report.minimize_runs:
            self._write(f"minimization: {_plural(report.minimize_runs, 'execution')}")
        self._write(
            f"findings: {_plural(len(report.crashes), 'crash')}, "
            f"{_plural(len(report.timeouts), 'timeout')}, "
            f"{_plural(len(report.invalid_returns), 'invalid return')}, "
            f"{_plural(len(report.warnings), 'warning')}"
        )
        for index, finding in enumerate(report.findings, start=1):
            self._write()
            self._write(f"[{finding.kind} {index}] {finding.category}: {finding.message}")
            self._write(f"  location:   {finding.file}:{finding.line}")
            self._write(f"  first seen: generation {finding.generation}, execution {finding.execution}")
            self._write(f"  hits:       {finding.count}")
            self._write("  input (minimized):" if finding.original is not None else "  input:")
            for name, value in finding.arguments.items():
                self._write(f"    {name} = {value}")
            if finding.original is not None:
                self._write("  original input:")
                for name, value in finding.original.items():
                    self._write(f"    {name} = {value}")
        self._write()
        self._write("  progress:")
        self._write(f"  {'gen':>5} {'execs':>7} {'coverage':>9} {'best':>9} {'findings':>9}")
        for stats in report.history:
            self._write(
                f"  {stats.generation:>5} {stats.executions:>7} {stats.coverage:>9} "
                f"{stats.best_fitness:>9.1f} {stats.findings:>9}"
            )
        self._write()

    def error(self, status: str, file: str, qualname: str, message: str) -> None:
        """Write a target that could not be fuzzed.

        Args:
            status: ``"ERROR"`` or ``"DIED"``.
            file: Path of the file containing the target.
            qualname: Qualified name of the target.
            message: Description of the problem.
        """
        self._write(f"---- {short_path(file)}::{qualname} ----")
        self._write(f"status: {status}")
        self._write(f"  {message}")
        self._write()

    def summary(self, summary: Summary) -> None:
        """Write the totals of the run.

        Args:
            summary: Totals over all targets.
        """
        self._write("==== Summary ====")
        self._write(f"targets:    {summary.targets}")
        self._write(f"executions: {summary.executions}")
        self._write(f"crashes:    {summary.crashes}")
        self._write(f"timeouts:   {summary.timeouts}")
        self._write(f"returns:    {summary.invalid_returns}")
        self._write(f"warnings:   {summary.warnings}")
        self._write(f"errors:     {summary.errors}")

    def close(self) -> None:
        """Close the log file."""
        self._file.close()
