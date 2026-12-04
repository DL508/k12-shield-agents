"""One command for everything, so you don't need to set any environment variables.

    python monitor.py collect init --profile mid_district
    python monitor.py collect doctor
    python monitor.py collect run --once
    python monitor.py collect calendar-import district.ics
    python monitor.py alerts test
    python monitor.py alerts run --dry-run
    python monitor.py pilot record | export FILE | import FILE | report | evaluate
    python monitor.py respond sync | list | approve ID --by NAME | serve

(The reports and dashboard are their own scripts: `python k12_report.py` and
`python dashboard.py`.) IT running this on a server can equivalently use
`python -m atd.collect ...` with PYTHONPATH set to the `src` folder.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

TOOLS = {"collect": "atd.collect.cli", "alerts": "atd.alerts.__main__",
         "pilot": "atd.pilot.__main__", "respond": "atd.respond.__main__"}


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help") or sys.argv[1] not in TOOLS:
        print("Usage: python monitor.py <tool> ...\n  tools: " + ", ".join(TOOLS) +
              "\n  reports: python k12_report.py   dashboard: python dashboard.py")
        return 0 if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help") else 2
    import importlib
    tool_main = importlib.import_module(TOOLS[sys.argv[1]]).main
    return tool_main(sys.argv[2:])


if __name__ == "__main__":
    sys.exit(main())
