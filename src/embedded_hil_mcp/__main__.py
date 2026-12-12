"""Allow `python -m embedded_hil_mcp` invocation."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
