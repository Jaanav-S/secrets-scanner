# leakscan

Scans files for credentials that should never be committed: cloud keys,
API tokens, private keys and long random-looking strings. It's built to run
as a git pre-commit hook so leaks are caught before they leave your machine.
