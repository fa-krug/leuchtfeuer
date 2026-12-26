# Vendored Opengrep rules

The generated Opengrep pipeline step runs **only with these vendored rules**: it downloads them from the
Leuchtfeuer server (`GET /api/v1/downloads/rules/opengrep.tar.gz`, built from this directory into the app image;
`--config .leuchtfeuer/rules/opengrep`;
Opengrep sends no metrics); it never downloads rules from a registry at scan time. Results must be
reproducible: the same image and the same commit produce the same findings.

```
rules/
├── opengrep/            → served as /api/v1/downloads/rules/opengrep.tar.gz (local CLI: LEUCHTFEUER_RULES_DIR)
│   ├── LICENSE          all rights reserved, covers the leuchtfeuer.* starter rules below
│   ├── python.yml       eval/exec, shell=True, hardcoded credentials, SQL string building,
│   │                    yaml.load, MD5/SHA-1, verify=False, pickle
│   ├── javascript.yml   eval/new Function, strings built for setTimeout/setInterval,
│   │                    innerHTML/document.write, child_process injection,
│   │                    MD5/SHA-1, rejectUnauthorized: false (JavaScript and TypeScript)
│   └── go.yml           SQL via fmt.Sprintf/concatenation, InsecureSkipVerify, MD5/SHA-1, sh -c
└── tests/               annotated test cases (one file per rule file), not shipped in the image
```

The starter set (17 rules, ids `leuchtfeuer.<language>.<name>`) was written for Leuchtfeuer; all rights
are reserved, as for the rest of it. Every rule carries `metadata.cwe`, `metadata.owasp` and a CVSS-like
`metadata.security-severity`, which Opengrep emits as SARIF rule properties; the server maps it to a
severity.

## Testing the rules

```sh
cd rules
opengrep test --config opengrep tests          # or: semgrep --test --metrics=off --config opengrep tests
opengrep validate opengrep                     # or: semgrep --validate --metrics=off --config opengrep
```

Each test file marks expected matches with `# ruleid: <id>` and expected non-matches with
`# ok: <id>` on the line above the code.

## Rule ids

Opengrep prefixes rule ids loaded from a directory with that directory's path
(`opt.leuchtfeuer.rules.opengrep.leuchtfeuer.python.eval-exec`). The CLI strips the prefix of the
rules directory (and of a `tools.opengrep.config` path from `.leuchtfeuer.yml`), so ids and
fingerprints do not depend on where the rules are installed.

## Vendoring the Opengrep community rules at a pinned commit

1. Pick a commit of <https://github.com/opengrep/opengrep-rules> and **check the license at that
   commit** (the license must allow redistribution with Leuchtfeuer; keep it next to the rules).
2. Vendor only rule directories of the languages Leuchtfeuer supports, never the repository root
   (Opengrep loads *every* YAML file below `--config`, including CI workflow files):

   ```sh
   COMMIT=<40-hex commit>
   git clone --filter=blob:none https://github.com/opengrep/opengrep-rules /tmp/opengrep-rules
   git -C /tmp/opengrep-rules checkout "$COMMIT"
   dest=rules/opengrep/community
   rm -r -f -- "$dest" && mkdir -p "$dest"
   for d in python javascript typescript go generic dockerfile yaml; do
     cp -r "/tmp/opengrep-rules/$d" "$dest/"
   done
   cp /tmp/opengrep-rules/LICENSE "$dest/LICENSE"
   # Test fixtures are not rules; drop everything that is not YAML.
   find "$dest" -type f ! -name '*.yaml' ! -name '*.yml' ! -name LICENSE -delete
   printf 'repository: https://github.com/opengrep/opengrep-rules\ncommit: %s\nvendored: %s\n' \
     "$COMMIT" "$(date -u +%F)" > "$dest/VENDORED"
   ```

3. Remove rules that need features Opengrep does not have or that are too noisy for a gate
   (`opengrep validate` reports invalid ones), then run the CLI against a few real repositories and
   compare the finding counts before and after.
4. Commit the result in one merge request titled `rules: vendor opengrep-rules <short commit>`.
   Renovate (custom manager on `VENDORED`) proposes updates; review the diff of the rules like code.

Because the rule id is part of the fingerprint, renaming or re-vendoring rules can make findings
appear as new and old ones as fixed; review such updates on the default branch first, before they
reach merge request pipelines.
