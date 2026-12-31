# Analysis environment for the first freeze

Addendum of 2026-11-22, written after the freeze. It changes neither the frozen protocol nor the freeze record; it says how to recreate the environment in which the frozen analysis was validated. The freeze record pins the interpreter and `cvss`, `numpy` and `pandas`. `pandas` also loads `python-dateutil`, which needs `tzdata`; this addendum pins every installed package.

## Environment

- CPython 3.12.13 on macOS 26.3.1 (arm64).
- Packages: [freeze-environment.lock](freeze-environment.lock), with exact versions and SHA-256 hashes for this platform. It includes `python-dateutil` 4.0.0 and `tzdata` 2026.6.
- Git 2.50.1, used by the freeze check to read the checked-out commit; `uv` 0.12.17 to build the environment.

## Recreating it

From a clean checkout of the frozen commit `69f3b3c`, with the freeze record copied in from `e189798`:

```sh
uv venv .venv --python 3.12.13
uv pip install --python .venv/bin/python --require-hashes -r freeze-environment.lock
```

On 2026-11-22 a fresh environment built this way validated the freeze record against a clean checkout of `69f3b3c` in real-run mode.

## Operational notes for the analysis day

- Keep the retrieved raw inputs and their provenance outside Git, as for the retrospective release.
- From day 120, run only the enrolment count, once a day, until it triggers.
- Retrieve the NVD feeds on the UTC day after the analysis day, so that the analysis day is complete in them.
- An EPSS day missing upstream, other than the nine listed in the record, stops the analysis by design. It is handled by a dated, reviewed correction note, not by editing the frozen code.
