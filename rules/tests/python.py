# Test cases for ../opengrep/python.yml (`opengrep test` / `semgrep --test`).
import hashlib
import os
import pickle
import ssl
import subprocess

import requests
import yaml


def cases(user, cursor, data):
    # ruleid: leuchtfeuer.python.eval-exec
    eval(user)
    # ok: leuchtfeuer.python.eval-exec
    eval("1 + 1")
    # ruleid: leuchtfeuer.python.eval-exec
    exec(data)

    # ruleid: leuchtfeuer.python.subprocess-shell-true
    subprocess.call(user, shell=True)
    # ok: leuchtfeuer.python.subprocess-shell-true
    subprocess.call(["ls", user])
    # ok: leuchtfeuer.python.subprocess-shell-true
    subprocess.run("ls -l", shell=True)
    # ruleid: leuchtfeuer.python.subprocess-shell-true
    os.system("rm -rf " + user)

    # ruleid: leuchtfeuer.python.hardcoded-password
    db_password = "hunter2-correct-horse"
    # ok: leuchtfeuer.python.hardcoded-password
    db_password = os.environ["DB_PASSWORD"]
    # ok: leuchtfeuer.python.hardcoded-password
    api_key = "changeme"

    # ruleid: leuchtfeuer.python.sql-string-building
    cursor.execute("SELECT * FROM users WHERE name = '" + user + "'")
    # ruleid: leuchtfeuer.python.sql-string-building
    cursor.execute(f"DELETE FROM users WHERE id = {user}")
    # ok: leuchtfeuer.python.sql-string-building
    cursor.execute("SELECT * FROM users WHERE name = %s", (user,))

    # ruleid: leuchtfeuer.python.yaml-unsafe-load
    yaml.load(data)
    # ruleid: leuchtfeuer.python.yaml-unsafe-load
    yaml.load(data, Loader=yaml.Loader)
    # ok: leuchtfeuer.python.yaml-unsafe-load
    yaml.load(data, Loader=yaml.SafeLoader)
    # ok: leuchtfeuer.python.yaml-unsafe-load
    yaml.safe_load(data)

    # ruleid: leuchtfeuer.python.weak-hash
    hashlib.md5(data)
    # ruleid: leuchtfeuer.python.weak-hash
    hashlib.sha1(data)
    # ok: leuchtfeuer.python.weak-hash
    hashlib.md5(data, usedforsecurity=False)
    # ok: leuchtfeuer.python.weak-hash
    hashlib.sha256(data)

    # ruleid: leuchtfeuer.python.tls-verify-disabled
    requests.get("https://example.com", verify=False)
    # ruleid: leuchtfeuer.python.tls-verify-disabled
    ssl._create_unverified_context()
    # ok: leuchtfeuer.python.tls-verify-disabled
    requests.get("https://example.com", timeout=5)

    # ruleid: leuchtfeuer.python.pickle-load
    pickle.loads(data)
