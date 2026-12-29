# leakscan

Scans files for credentials that should never be committed: cloud keys,
API tokens, private keys and long random-looking strings. It's built to run
as a git pre-commit hook so leaks are caught before they leave your machine.

## Usage

```
python leakscan.py .                 # scan a directory
python leakscan.py src/ config.yml   # scan specific paths
python leakscan.py . --json          # machine-readable output
git diff --cached --name-only | python leakscan.py --stdin-paths
```

Exits with status 1 when anything is found.

## Pre-commit hook

```
cp pre-commit .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

The hook scans only the files staged for the commit.
