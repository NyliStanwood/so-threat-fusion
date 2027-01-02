"""Makes the pipeline package importable from the tests, and lists the source files to check.

The tests do "import _path" first: it adds data-fusion-pipeline/ and its tests/ folder
to the places Python searches.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]  # data-fusion-pipeline/
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
SOURCES = [ROOT / "data-pipeline.py"] + sorted((ROOT / "pipeline").rglob("*.py"))
# Test code that other tests rely on. It has to run on Python 3.9 as well.
TEST_HELPERS = [ROOT / "tests" / "run.py", ROOT / "tests" / "fixtures" / "build.py"]
