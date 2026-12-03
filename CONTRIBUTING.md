# Contributing

Use Python 3.11 or newer and install editable test dependencies:

```bash
python -m pip install -e '.[test]'
python -m pytest -q
python -m build
```

Keep the public core independent of web frameworks, ORM, and deployment-specific secrets. Preserve the DanaPol v1 manifest and API contracts unless a documented version change is necessary. For each new authentication or authorization feature, include negative tests, especially cross-user and cross-tenant access. For write operations, test idempotency and rollback. Use fake service origins and keys in examples and tests. Do not commit credentials or data. Contributions are licensed under MIT.
