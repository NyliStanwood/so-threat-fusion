"""Makes the pipeline package importable from the tests, and lists the source files to check.

The tests do "import _path" first: it adds data-fusion-pipeline/ to the places Python searches.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]  # data-fusion-pipeline/
sys.path.insert(0, str(ROOT))
SOURCES = [ROOT / "data-pipeline.py"] + sorted((ROOT / "pipeline").rglob("*.py"))
