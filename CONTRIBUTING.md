# Contributing

1. Explain the proposed behavior change and its privacy or network effects.
2. Add regression tests using mocks or synthetic fixtures. Do not rely on live hosts or providers in CI.
3. Run `pytest -q`, `ruff check .`, `ruff format --check .` and `bandit -r src`.
4. Keep direct checks and third-party disclosure opt-in, and update the docs and schema version if compatibility changes.
5. Before releasing, inspect the source archive and run a secret scan. Do not commit `.env`, private keys, credentials, live reports, caches, virtual environments, or generated packaging files.
