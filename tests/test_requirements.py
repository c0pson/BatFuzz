"""Tests of the functional requirements FR1-FR7, run in-process with fixed seeds."""

from dataclasses import asdict
import ast
import sys

import pytest

from batfuzz import fuzz
from batfuzz.fuzzer import FuzzReport
from batfuzz.genome import schema_of
from batfuzz.registry import _registry
from batfuzz.report import status_of

import targets
from conftest import run, target_of


def kinds(report: FuzzReport) -> list[str]:
    """List the kinds of all findings of a report.

    Args:
        report: The report to inspect.

    Returns:
        list[str]: The kind of every finding, in the order they were found.
    """
    return [f.kind for f in report.findings]


class TestFR1Decorator:
    """FR1: a function is selected for fuzzing with a decorator and its parameters."""

    def test_registers_target_with_parameters(self) -> None:
        """The decorator stores every parameter in the registry."""
        target = target_of(targets.hangs)
        assert target.qualname == "hangs"
        assert target.iterations == 3
        assert target.timeout == 0.05
        assert target_of(targets.allocates).mem_limit == 64 * 1024 * 1024
        assert target_of(targets.magic_seeded).seeds == ({"text": targets.MAGIC},)
        assert target_of(targets.untyped).types == (int, str)
        assert target_of(targets.wrong_return_unchecked).check_return is False
        assert target_of(targets.crashes_above_no_minimize).minimize == 0

    def test_bare_decorator_uses_defaults(self) -> None:
        """``@fuzz`` without arguments registers the documented defaults."""
        @fuzz
        def plain(x: int) -> int:
            """Return the argument unchanged.

            Args:
                x: Any integer.

            Returns:
                int: ``x``.
            """
            return x

        target = target_of(plain)
        assert (target.iterations, target.seeds, target.mem_limit, target.timeout) == (1000, (), None, None)
        assert target.check_return is True
        assert target.minimize == 1000

    def test_decorated_function_behaves_unchanged(self) -> None:
        """Decorating keeps the result, name and docstring of the function."""
        assert targets.never_fails(2, "abc", True) == 5
        assert targets.never_fails.__name__ == "never_fails"
        assert "declared type" in (targets.never_fails.__doc__ or "")
        with pytest.raises(ValueError, match="too big"):
            targets.crashes_above(1001, "")

    @pytest.mark.parametrize(
        ("options", "error"),
        [
            ({"mem_limit": "lots"}, ValueError),
            ({"mem_limit": 0}, ValueError),
            ({"mem_limit": 1.5}, TypeError),
            ({"timeout": 0}, ValueError),
            ({"timeout": "1s"}, TypeError),
            ({"minimize": -1}, ValueError),
            ({"minimize": True}, TypeError),
            ({"types": (int, 3)}, TypeError),
            ({"types": (int | str, "bytes")}, TypeError),
        ],
    )
    def test_rejects_invalid_parameters(self, options: dict[str, object], error: type[Exception]) -> None:
        """Invalid decorator arguments fail immediately with a clear error.

        Args:
            options: Keyword arguments passed to ``fuzz``.
            error: The exception expected for them.
        """
        before = dict(_registry)
        with pytest.raises(error):
            fuzz(**options)
        assert _registry == before

    def test_types_argument_fuzzes_untyped_function(self, seed: int) -> None:
        """With ``types``, a function without type hints is fuzzed and its bug found.

        Args:
            seed: Random seed of the run.
        """
        report = run(targets.untyped, seed)
        assert [(f.kind, f.category) for f in report.findings] == [("crash", "TypeError")]

    def test_types_argument_accepts_union(self, seed: int) -> None:
        """A union given as ``types`` fuzzes the parameter with every member type.

        Args:
            seed: Random seed of the run.
        """
        report = run(targets.untyped_union, seed)
        assert [(f.kind, f.category) for f in report.findings] == [("crash", "TypeError")]


class TestFR2InitialGeneration:
    """FR2: the first generation comes from user seeds or generated values."""

    def test_seed_is_executed_in_first_generation(self, seed: int) -> None:
        """A bug reachable only from the seed is found in generation 0.

        Args:
            seed: Random seed of the run.
        """
        report = run(targets.magic_seeded, seed)
        assert [f.category for f in report.findings] == ["LookupError"]
        assert report.findings[0].generation == 0

    def test_same_bug_is_not_found_without_seed(self, seed: int) -> None:
        """Without the seed, the same bug stays hidden, so the seed made the difference.

        Args:
            seed: Random seed of the run.
        """
        assert run(targets.magic_unseeded, seed).findings == []

    def test_seed_with_wrong_parameters_is_rejected(self) -> None:
        """A seed naming unknown parameters is reported instead of being ignored."""
        @fuzz(iterations=10, seeds=[{"wrong": 1}])
        def seeded(x: int) -> None:
            """Do nothing.

            Args:
                x: Any integer.
            """

        with pytest.raises(ValueError, match="seed does not match"):
            run(seeded)

    def test_generated_values_match_type_hints(self) -> None:
        """Without seeds, the generated inputs have the types of the hints."""
        seen: list[tuple[type, type, type]] = []

        @fuzz(iterations=200)
        def record(x: int, text: str, data: bytes) -> None:
            """Remember the types of the arguments.

            Args:
                x: Any integer.
                text: Any string.
                data: Any bytes.
            """
            seen.append((type(x), type(text), type(data)))

        run(record)
        assert len(seen) == 200
        assert set(seen) == {(int, str, bytes)}

    @pytest.mark.parametrize(
        "source",
        [
            "def f(x: int, /) -> None: ...",
            "def f(x) -> None: ...",
            "def f(x: list[int]) -> None: ...",
        ],
        ids=["positional-only", "no-hint", "unsupported-type"],
    )
    def test_unfuzzable_signatures_are_rejected(self, source: str) -> None:
        """Parameters BatFuzz cannot generate values for raise ``TypeError``.

        Args:
            source: Source code of the function ``f`` to inspect.
        """
        namespace: dict[str, object] = {}
        exec(source, namespace)
        with pytest.raises(TypeError):
            schema_of(namespace["f"])

    def test_parameter_with_default_and_no_hint_is_skipped(self) -> None:
        """An untyped parameter with a default value keeps its default."""
        def f(x: int, y=5) -> None:
            """Do nothing.

            Args:
                x: Any integer.
                y: Keeps its default.
            """

        assert list(schema_of(f)) == ["x"]
        with pytest.raises(TypeError, match="types gives 1"):
            schema_of(f, (int,))


class TestFR3ReadableOutput:
    """FR3: results are plain Python values, not raw bytes to convert."""

    def test_arguments_are_python_literals(self, seed: int) -> None:
        """Every reported argument parses back to a value of the hinted type.

        Args:
            seed: Random seed of the run.
        """
        report = run(targets.crashes_above, seed)
        arguments = report.findings[0].arguments
        assert set(arguments) == {"x", "name"}
        assert type(ast.literal_eval(arguments["x"])) is int
        assert type(ast.literal_eval(arguments["name"])) is str

    def test_custom_type_is_shown_with_its_repr(self) -> None:
        """An argument of a user-defined type is shown as its ``repr``."""
        report = run(targets.on_diagonal)
        assert report.findings[0].arguments["p"].startswith("Point(x=")


class TestFR4Detection:
    """FR4: errors, warnings, timeouts and exceeded memory limits are detected."""

    def test_clean_function_has_no_findings(self, seed: int) -> None:
        """A function that cannot fail is reported as OK after all executions.

        Args:
            seed: Random seed of the run.
        """
        report = run(targets.never_fails, seed)
        assert report.findings == []
        assert report.executions == 300
        assert status_of(report) == "OK"

    def test_crash_is_detected(self, seed: int) -> None:
        """A function that always raises is reported as a failing crash.

        Args:
            seed: Random seed of the run.
        """
        report = run(targets.always_crashes, seed)
        assert kinds(report) == ["crash"]
        finding = report.findings[0]
        assert finding.category == "RuntimeError"
        assert finding.file == target_of(targets.always_crashes).file
        assert finding.message.startswith("always fails for ")
        assert status_of(report) == "FAIL"

    def test_crash_behind_condition_is_detected(self, seed: int) -> None:
        """A bug that needs a specific input range is still found.

        Args:
            seed: Random seed of the run.
        """
        assert [f.category for f in run(targets.crashes_above, seed).findings] == ["ValueError"]

    def test_warning_is_detected_without_failing(self, seed: int) -> None:
        """A warning is reported, but the target does not fail.

        Args:
            seed: Random seed of the run.
        """
        report = run(targets.warns, seed)
        assert [(f.kind, f.category, f.message) for f in report.findings] == [("warning", "UserWarning", "long input")]
        assert report.failures == []
        assert status_of(report) == "WARN"

    def test_timeout_is_detected(self) -> None:
        """A function that never returns is interrupted and reported."""
        report = run(targets.hangs)
        assert kinds(report) == ["timeout"]
        assert report.findings[0].count == 3
        assert report.executions == 3

    @pytest.mark.skipif(sys.platform != "linux", reason="memory limits are supported on Linux only")
    def test_memory_limit_is_detected(self) -> None:
        """Allocating more than the limit is reported as a memory finding."""
        report = run(targets.allocates)
        assert kinds(report) == ["memory"]
        assert report.findings[0].category == "MemoryError"

    def test_invalid_return_is_detected(self) -> None:
        """A return value not matching the hint is reported."""
        report = run(targets.wrong_return)
        assert kinds(report) == ["return"]
        assert report.returns == "int"

    def test_return_check_can_be_disabled(self) -> None:
        """With ``check_return=False`` the same function is OK."""
        assert run(targets.wrong_return_unchecked).findings == []

    def test_union_finds_bug_of_every_member(self, seed: int) -> None:
        """Both member types of a union are fuzzed in one run, finding the bug of each.

        Args:
            seed: Random seed of the run.
        """
        assert sorted(f.category for f in run(targets.lookup, seed).findings) == ["IndexError", "KeyError"]

    def test_union_seed_is_accepted(self) -> None:
        """A seed for a union parameter may hold any member type."""
        @fuzz(iterations=20, seeds=[{"key": "abc", "default": None}, {"key": 5, "default": b""}])
        def seeded(key: int | str, default: bytes | None) -> None:
            """Do nothing.

            Args:
                key: Any integer or string.
                default: Any bytes or ``None``.
            """

        assert run(seeded).findings == []

    def test_custom_gene_finds_bug(self, seed: int) -> None:
        """A user-defined gene generates values that reach the bug.

        Args:
            seed: Random seed of the run.
        """
        assert [f.category for f in run(targets.on_diagonal, seed).findings] == ["ArithmeticError"]


class TestNFR5Reliability:
    """NFR5: exceptions of the target do not end the fuzzing session."""

    def test_sys_exit_is_a_crash(self, seed: int) -> None:
        """``sys.exit`` in the target is reported and fuzzing continues.

        Args:
            seed: Random seed of the run.
        """
        report = run(targets.exits, seed)
        assert [(f.kind, f.category, f.message) for f in report.findings] == [("crash", "SystemExit", "3")]
        assert report.findings[0].arguments == {"x": "-1"}
        assert report.executions == 300

    def test_keyboard_interrupt_stops_fuzzing(self) -> None:
        """Ctrl+C still stops the fuzzer instead of being reported as a crash."""
        with pytest.raises(KeyboardInterrupt):
            run(targets.interrupted)


class TestFR6Deduplication:
    """FR6: repeated crashes are grouped by type and location."""

    def test_same_crash_is_reported_once(self, seed: int) -> None:
        """Every execution fails identically, giving one finding hit every time.

        Args:
            seed: Random seed of the run.
        """
        report = run(targets.always_crashes, seed)
        assert len(report.findings) == 1
        assert report.findings[0].count == report.executions == 200

    def test_different_crashes_are_reported_separately(self, seed: int) -> None:
        """Two exceptions at two lines give two findings.

        Args:
            seed: Random seed of the run.
        """
        report = run(targets.two_bugs, seed)
        found = {f.category: f for f in report.findings}
        assert set(found) == {"ValueError", "OverflowError"}
        assert found["ValueError"].line != found["OverflowError"].line
        assert sum(f.count for f in report.findings) <= report.executions


class TestFR7Minimization:
    """FR7: inputs causing a finding are minimized while still triggering it."""

    def test_integer_shrinks_to_boundary(self, seed: int) -> None:
        """The smallest integer above the threshold is reported.

        Args:
            seed: Random seed of the run.
        """
        finding = run(targets.crashes_above, seed).findings[0]
        assert finding.arguments == {"x": "1001", "name": "''"}

    def test_string_shrinks_to_trigger(self, seed: int) -> None:
        """Only the character that causes the crash is left.

        Args:
            seed: Random seed of the run.
        """
        finding = run(targets.needs_char, seed).findings[0]
        assert finding.arguments == {"text": "'<'"}

    def test_minimized_input_still_crashes(self, seed: int) -> None:
        """Calling the function with the minimized input raises the same exception.

        Args:
            seed: Random seed of the run.
        """
        for finding in run(targets.two_bugs, seed).findings:
            x = ast.literal_eval(finding.arguments["x"])
            with pytest.raises(Exception) as caught:
                targets.two_bugs(x)
            assert type(caught.value).__name__ == finding.category

    def test_original_input_is_kept(self, seed: int) -> None:
        """When the input was simplified, the first input is still reported.

        Args:
            seed: Random seed of the run.
        """
        finding = run(targets.crashes_above, seed).findings[0]
        if finding.original is not None:
            assert ast.literal_eval(finding.original["x"]) > 1001
        else:
            assert finding.arguments["x"] == "1001"

    def test_warning_input_is_minimized(self, seed: int) -> None:
        """The input of a warning shrinks to the shortest one emitting it.

        Args:
            seed: Random seed of the run.
        """
        assert run(targets.warns, seed).findings[0].arguments == {"data": repr(b"\x00" * 4)}

    def test_minimization_can_be_disabled(self, seed: int) -> None:
        """With ``minimize=0`` the first input is reported unchanged.

        Args:
            seed: Random seed of the run.
        """
        report = run(targets.crashes_above_no_minimize, seed)
        assert report.minimize_runs == 0
        assert report.findings[0].original is None

    def test_minimization_does_not_change_counts(self, seed: int) -> None:
        """Minimization runs are counted separately from fuzzing executions.

        Args:
            seed: Random seed of the run.
        """
        report = run(targets.always_crashes, seed)
        assert report.executions == 200
        assert report.findings[0].count == 200
        assert report.findings[0].arguments == {"x": "0"}
        assert report.minimize_runs > 0


class TestReproducibility:
    """A fixed seed makes the whole run reproducible."""

    @pytest.mark.parametrize("func", [targets.two_bugs, targets.needs_char, targets.on_diagonal], ids=lambda f: f.__name__)
    def test_same_seed_same_report(self, func: object, seed: int) -> None:
        """Two runs with the same seed produce identical findings and history.

        Args:
            func: The decorated function to fuzz.
            seed: Random seed of both runs.
        """
        first, second = run(func, seed), run(func, seed)
        assert [asdict(f) for f in first.findings] == [asdict(f) for f in second.findings]
        assert first.history == second.history
        assert first.minimize_runs == second.minimize_runs

    def test_iterations_override(self) -> None:
        """An explicit iteration count overrides the decorator."""
        assert run(targets.never_fails, iterations=70).executions == 70
