import sys
from pathlib import Path

# Add project root to Python path so "import app..." works in tests
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

