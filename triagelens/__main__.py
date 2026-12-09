"""Allow `python -m triagelens` invocation."""

import sys
from triagelens.cli import main

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nTriageLens stopped.")
        sys.exit(0)
