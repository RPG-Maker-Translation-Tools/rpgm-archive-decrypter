# Python tests

[`test_bindings.py`](test_bindings.py) checks the installed package: round trips, in-memory and empty archives, short and failing I/O, payload reentrancy and threads, and large sources.

Run from the repository root, in an active virtual environment.

```sh
maturin develop -m python/Cargo.toml --profile python-dev
python -m unittest discover -s python/tests
```
