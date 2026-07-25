"""Run the demo from the project root without installing the package."""

from pathlib import Path
import sys

# Convenience entry point for classroom machines where creating a venv or
# installing the package is not available. The package itself remains src-based.
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from hybrid_health_crypto.demo import main


if __name__ == "__main__":
    main()
