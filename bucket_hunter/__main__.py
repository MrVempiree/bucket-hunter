"""Allow `python -m bucket_hunter ...`."""
from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
