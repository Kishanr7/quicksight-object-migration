# Contributing

Use Python 3.10 through 3.14 in a virtual environment. Install OpenSSL for the local TLS integration tests.

```sh
python -m pip install -e .
python -m unittest discover -s tests -v
python -m pip install pyflakes
python -m pyflakes quicksight_migration tests
```

Behavior changes require regression tests and user-facing documentation. Use synthetic fixtures and local AWS doubles in automated tests.

Pull requests are squash merged after the required checks pass. Use the subject `<PR title> (#N)`.
