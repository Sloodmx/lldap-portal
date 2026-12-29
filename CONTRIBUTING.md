# Contributing

Bug reports, ideas and pull requests are welcome.

## Before opening a pull request

Run the test suite from the repository root:

```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q
```

CI also runs Bandit and pip-audit; the commands are in the
[README](README.md#development-and-ci).

## License of contributions

By submitting a contribution to this repository, you agree that it is
licensed under the MIT License (see [LICENSE](LICENSE)), and you confirm
that you have the right to submit it under those terms. You keep the
copyright to your contribution.
