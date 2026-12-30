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

## Rules

| Rule | Looks for |
|---|---|
| `aws-access-key` | AWS access key IDs |
| `github-token` | GitHub personal access and app tokens |
| `slack-token` | Slack bot and user tokens |
| `stripe-live-key` | Stripe live secret keys |
| `google-api-key` | Google API keys |
| `private-key` | PEM private key blocks |
| `generic-secret` | `password = "..."`, `api_key: "..."` and similar |
| `high-entropy` | Long quoted strings that look random |

Matches are always printed redacted.

## Suppressing false positives

- Put `leakscan:allow` in a comment on the line.
- List path patterns in a `.leakscanignore` file, one per line.

## Tests

```
python -m pytest
```
