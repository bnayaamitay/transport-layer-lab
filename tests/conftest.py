# tests/conftest.py
"""Lets the tests import the modules in the project root."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
