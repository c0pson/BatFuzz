"""Utilities for fuzzing target functions."""

def fuzz_target(func: function, iterations: int):
    """Run a target function repeatedly to discover crashes.

    Args:
        func: The function to fuzz.
        iterations: The number of times to invoke the target function.
    """
    for i in range(iterations):
        kwargs = None # TODO: generate_args(func, rng)
        try:
            func()
        except Exception as e:
            print(e) # TODO: create list of all exceptions and add crash to crash counter
