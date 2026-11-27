"""Pytest bootstrap: put src/ on sys.path so `import gatekeep...` works
without an installed package (no pyproject yet in this repo)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
