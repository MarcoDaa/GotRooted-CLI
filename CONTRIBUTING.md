# Contributing

Thanks for helping improve GotRooted CLI.

## Local setup

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
```

The test suite uses a local mock server and must not require live API access. Add tests when changing request construction, output rendering, validation, or error handling.

## Guidelines

- Keep runtime dependencies at zero unless there is a clear user benefit.
- Use only documented public endpoints and preserve their rate-limit behavior.
- Never add automatic high-volume pagination, parallel request fan-out, API-key scraping, or exploit execution.
- Keep `--json` output machine-readable and send diagnostics to stderr.
- Validate user-controlled input and use HTTPS for remote services.
- Update the README and changelog for user-facing changes.
- Keep the IP lookup explicitly opt-in and disclose the external provider.

## Live smoke checks

Live checks are optional, can consume API capacity, and are not part of the unit suite. If needed, run one request per check and do not put them in CI:

```bash
gotrooted cve CVE-2024-3094 --json
gotrooted search CVE-2024-3094 --limit 1 --json
gotrooted trending --limit 1 --json
```

Do not loop or continuously poll the public service.
