"""Tiny fixture application for `leuchtfeuer run --no-upload` smoke tests."""
import os
import subprocess
import sys


def run(cmd):
    # Ruff S602/bandit B602: shell=True with user input.
    return subprocess.call(cmd, shell=True)


def evaluate(expr):
    return eval(expr)  # leuchtfeuer:ignore ruff:S307 fixture: demonstrates an inline suppression


def unused():
    value = 1
    return None


if __name__ == "__main__":
    run(sys.argv[1])
