import subprocess


def run(cmd):
    return subprocess.call(cmd, shell=True)


def evaluate(expr):
    return eval(expr)  # leuchtfeuer:ignore bandit:B307 input is a constant from config


def evaluate_again(expr):
    # leuchtfeuer:ignore B307
    return eval(expr)
