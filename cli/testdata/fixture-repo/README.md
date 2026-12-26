# CLI fixture repository

Used by the smoke test `make smoke` in `cli/`: it contains a Python file with findings for
ruff/bandit/opengrep, a shell script for shellcheck and a **fake** API key in
`app/settings.py` for gitleaks (secret masking and hashing). Nothing here is a real credential.
