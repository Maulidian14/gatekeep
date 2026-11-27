"""Tiny calculator package — the demo-repo target of GATEKEEP triage.

Deliberately small: one module, one test file. The agent runs this
package's pytest suite as part of every demo triage run.
"""


def add(a, b):
    """Return a + b."""
    return a + b


def multiply(a, b):
    """Return a * b."""
    return a * b
