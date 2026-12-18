"""Run application tests with live credentials and network access disabled."""
import argparse
import os
from pathlib import Path
import runpy
import socket
import sys
import unittest
from unittest.mock import patch


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("suite", "backend", "url-matrix"), default="suite", nargs="?")
    args = parser.parse_args()
    backend = Path(__file__).resolve().parents[1]
    os.chdir(backend)
    sys.path.insert(0, str(backend))
    import test_bootstrap  # noqa: F401

    attempts = []

    def blocked(*args, **kwargs):
        attempts.append(True)
        raise RuntimeError("Network access disabled during offline tests")

    code = 1
    with patch.object(socket.socket, "connect", blocked), \
         patch.object(socket.socket, "connect_ex", blocked), \
         patch.object(socket, "getaddrinfo", blocked), \
         patch.object(socket, "create_connection", blocked):
        if args.mode == "suite":
            suite = unittest.defaultTestLoader.discover(str(backend), pattern="test_*.py")
            code = 0 if unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful() else 1
        else:
            script = "test_backend.py" if args.mode == "backend" else "test_url_matrix.py"
            try:
                runpy.run_path(str(backend / script), run_name="__main__")
                code = 0
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else int(exc.code is not None)
    print(f"Blocked network attempts: {len(attempts)}")
    return 1 if attempts else code


if __name__ == "__main__":
    sys.exit(main())
