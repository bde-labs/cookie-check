"""Run the command line tool with python3 -B -m cookie_check."""
import sys

from cookie_check.cli import main

if __name__ == "__main__":
    sys.exit(main())
