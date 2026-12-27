#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""跑全部测试套件：python3 tests/run_all.py [-q]"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for path in (ROOT, HERE):
    if path not in sys.path:
        sys.path.insert(0, path)

os.environ.setdefault("RACCOON_QUIET", "1")

SUITES = ("test_units", "test_gateway", "test_socks5", "test_modules", "test_claim_slider", "test_claim_replay", "test_upstream_pool")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    verbose = 2
    if "-q" in argv:
        verbose = 1
        argv.remove("-q")
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for name in SUITES:
        suite.addTests(loader.loadTestsFromName(name))
    result = unittest.TextTestRunner(verbosity=verbose).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
