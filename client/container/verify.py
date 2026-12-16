"""Mandatory container acceptance: missing Tk, WebSocket or skipped tests fail."""

import sys
import unittest


def main():
    import tkinter
    import websockets

    root = tkinter.Tk()
    root.withdraw()
    root.update()
    root.destroy()
    print(f"Project runtime: Python {sys.version.split()[0]}, Tk {tkinter.TkVersion}, websockets {websockets.__version__}")
    suite = unittest.defaultTestLoader.discover("tests/client", top_level_dir=".")
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    if result.skipped:
        print("Required project acceptance must not skip tests.", file=sys.stderr)
        return 1
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
