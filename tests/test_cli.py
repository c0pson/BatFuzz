"""End-to-end tests of the ``batfuzz`` command (FR5 and the non-functional requirements).

The command is run in a separate interpreter, exactly as a user or a CI
pipeline runs it, on the target files in ``tests/fixtures``.
"""

from importlib.metadata import version
from dataclasses import dataclass
from pathlib import Path
import subprocess
import sys

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
"""Directory with the target files fuzzed by these tests."""


@dataclass(frozen=True)
class Result:
    """Outcome of one ``batfuzz`` run.

    Attributes:
        code: The exit code.
        output: Standard output and standard error combined.
        log: Content of the log file, or ``""`` if none was written.
    """
    code: int
    output: str
    log: str


def batfuzz(tmp_path: Path, *files: str, args: tuple[str, ...] = ()) -> Result:
    """Run ``python -m batfuzz`` on fixture files with a fixed seed.

    Args:
        tmp_path: Working directory of the run, which receives the log.
        *files: Fixture files, relative to ``FIXTURES``.
        args: Additional command line arguments.

    Returns:
        Result: The exit code, the output and the log of the run.
    """
    log = tmp_path / "batfuzz.log"
    command = [sys.executable, "-m", "batfuzz", *(str(FIXTURES / f) for f in files), "-s", "0", "-l", str(log), *args]
    done = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, timeout=120, check=False)
    return Result(done.returncode, done.stdout + done.stderr, log.read_text(encoding="utf-8") if log.exists() else "")


def test_clean_file_exits_with_zero(tmp_path: Path) -> None:
    """A file without bugs passes, which lets a CI pipeline succeed.

    Args:
        tmp_path: Working directory of the run.
    """
    result = batfuzz(tmp_path, "clean.py")
    assert result.code == 0, result.output
    assert "[ OK  ]" in result.output
    assert "status: OK" in result.log


def test_buggy_file_exits_with_one(tmp_path: Path) -> None:
    """A file with a crash fails the run, which lets a CI pipeline fail.

    Args:
        tmp_path: Working directory of the run.
    """
    result = batfuzz(tmp_path, "buggy.py")
    assert result.code == 1
    assert "[FAIL ]" in result.output
    assert "[WARN ]" in result.output


def test_log_file_describes_findings(tmp_path: Path) -> None:
    """FR5: the log lists counts, locations and the inputs of every finding.

    Args:
        tmp_path: Working directory of the run.
    """
    log = batfuzz(tmp_path, "buggy.py").log
    assert "findings: 1 crash, 0 timeouts, 0 invalid returns, 0 warnings" in log
    assert "findings: 0 crashes, 0 timeouts, 0 invalid returns, 1 warning" in log
    assert "[crash 1] ValueError: invalid literal for int()" in log
    assert "[warning 1] DeprecationWarning: legacy mode" in log
    assert f"location:   {FIXTURES / 'buggy.py'}:" in log
    assert "input (minimized):\n    text = ''\n" in log
    assert "input:\n    flag = True\n" in log
    assert "hits:" in log
    assert "first seen: generation 0" in log
    assert "crashes:    1" in log
    assert "warnings:   1" in log


def test_no_log_option(tmp_path: Path) -> None:
    """``--no-log`` runs without writing a log file.

    Args:
        tmp_path: Working directory of the run.
    """
    result = batfuzz(tmp_path, "clean.py", args=("--no-log",))
    assert result.code == 0
    assert result.log == ""
    assert not (tmp_path / "batfuzz.log").exists()


def test_seed_makes_log_reproducible(tmp_path: Path) -> None:
    """Two runs with the same seed write the same findings.

    Args:
        tmp_path: Working directory of the runs.
    """
    def findings(log: str) -> list[str]:
        """Keep the lines of a log that do not depend on timing.

        Args:
            log: The content of the log file.

        Returns:
            list[str]: Lines without dates and durations.
        """
        return [line for line in log.splitlines() if "duration" not in line and "BatFuzz run" not in line]

    first = batfuzz(tmp_path, "buggy.py", args=("-w", "1")).log
    second = batfuzz(tmp_path, "buggy.py", args=("-w", "1")).log
    assert findings(first) == findings(second)


def test_same_names_in_different_files(tmp_path: Path) -> None:
    """Functions and files with equal names are fuzzed as separate targets.

    Args:
        tmp_path: Working directory of the run.
    """
    result = batfuzz(tmp_path, "dup_a", "dup_b")
    assert "2 targets" in result.output
    assert "from dup_a" in result.log
    assert "from dup_b" in result.log


def test_no_targets_is_an_error(tmp_path: Path) -> None:
    """Pointing the fuzzer at code without targets fails instead of passing silently.

    Args:
        tmp_path: Working directory of the run.
    """
    empty = tmp_path / "empty.py"
    empty.write_text("x = 1\n", encoding="utf-8")
    done = subprocess.run([sys.executable, "-m", "batfuzz", str(empty), "--no-log"], cwd=tmp_path, capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 1
    assert "no @fuzz targets found" in done.stdout


def test_segfault_is_reported_not_fatal(tmp_path: Path) -> None:
    """NFR5: a worker killed by a segmentation fault is reported, the fuzzer finishes.

    Args:
        tmp_path: Working directory of the run.
    """
    result = batfuzz(tmp_path, "segfault.py")
    assert result.code == 1
    assert "[DIED ]" in result.output
    assert "Summary:" in result.output
    assert "worker process died" in result.log


@pytest.mark.parametrize("workers", ["1", "2"])
def test_segfault_does_not_affect_other_targets(tmp_path: Path, workers: str) -> None:
    """NFR3/NFR5: a segmentation fault in one target leaves the other targets intact.

    The crashing target is discovered first, so with one worker every other
    target runs after the dead worker, and with two workers alongside it.

    Args:
        tmp_path: Working directory of the run.
        workers: Number of parallel workers.
    """
    result = batfuzz(tmp_path, "segfault.py", "clean.py", "buggy.py", args=("-w", workers))
    assert result.output.count("[DIED ]") == 1
    assert "segfault.py::dereference_null" in result.output
    assert any(line.startswith("[ OK  ]") and "clean.py::add" in line for line in result.output.splitlines())
    assert "[crash 1] ValueError: invalid literal for int()" in result.log
    assert "status: WARN" in result.log
    assert "4 targets" in result.output
    assert result.code == 1


def test_invalid_worker_count_is_rejected(tmp_path: Path) -> None:
    """A worker count below one is a usage error, not a crash.

    Args:
        tmp_path: Working directory of the run.
    """
    result = batfuzz(tmp_path, "clean.py", args=("-w", "0"))
    assert result.code == 2
    assert "--workers must be at least 1" in result.output


def test_sys_exit_is_reported_as_crash(tmp_path: Path) -> None:
    """NFR5: a target calling ``sys.exit`` is reported like any other crash.

    Fuzzing continues after the exit, so the second bug is found too.

    Args:
        tmp_path: Working directory of the run.
    """
    result = batfuzz(tmp_path, "exits.py")
    assert result.code == 1
    assert "[FAIL ]" in result.output
    assert "] SystemExit: 1\n" in result.log
    assert "ValueError: too big" in result.log
    assert "executions: 300" in result.log


@pytest.mark.parametrize("flag", ["--version", "-V"])
def test_version_option(tmp_path: Path, flag: str) -> None:
    """``--version`` prints the installed version and exits without fuzzing.

    Args:
        tmp_path: Working directory of the run.
        flag: The long or the short form of the option.
    """
    done = subprocess.run([sys.executable, "-m", "batfuzz", flag], cwd=tmp_path, capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0
    assert done.stdout.strip() == f"batfuzz {version('batfuzz')}"
    assert not (tmp_path / "batfuzz.log").exists()
