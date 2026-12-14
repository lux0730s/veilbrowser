# Contributing

Bug fixes, engine adapter improvements, and tracker/ARIA edge-case tests are welcome.

## Guidelines

1. Keep third-party browser internals behind `src/veilbrowser/engines/base.py`.
2. Do not inject marker attributes or global variables into target page DOMs.
3. Never commit personal logs, `.env` files, or credentials.
4. Run the unit suite before opening a PR:

```bash
python -m compileall -q src tests
pytest tests/test_unit_modules.py tests/test_mcp_server.py -k "not subprocess" -v
```
