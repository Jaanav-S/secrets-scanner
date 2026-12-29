import leakscan as ls

# Fake credentials are assembled at runtime so this file never contains a
# literal that looks like a real secret to other scanners.
AWS = "AKIA" + "Q3EGRZ7XN2" + "BTLP4K"
GITHUB = "ghp" + "_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z" + "Ab"
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----"
RANDOM = "q7Ve" + "Lz9Rk2Pw8Xt4Nm6Bc1Hy5Jd3Gf0Sa"


def rules(text):
    return [f.rule for f in ls.scan_text(text)]


def test_aws_key():
    assert rules(f'aws_key_id = "{AWS}"')[0] == "aws-access-key"


def test_github_token():
    assert "github-token" in rules(f"TOKEN={GITHUB}")


def test_private_key_block():
    assert rules(PEM) == ["private-key"]


def test_generic_secret_assignment():
    assert rules('db_password = "s3cr3t-Pa55w0rd"') == ["generic-secret"]
    assert rules("api_key: 'Zx81kd02mmq'") == ["generic-secret"]


def test_placeholders_are_ignored():
    assert rules('password = "changeme123"') == []
    assert rules('api_key = "your-api-key-here"') == []


def test_high_entropy_string():
    assert rules(f'session = "{RANDOM}"') == ["high-entropy"]


def test_ordinary_strings_are_not_flagged():
    assert rules('message = "the quick brown fox jumps over the lazy dog"') == []
    assert rules('path = "src/components/navigation/sidebar.tsx"') == []


def test_allow_marker():
    assert rules(f'key = "{AWS}"  # leakscan:allow') == []


def test_matches_are_redacted():
    finding = ls.scan_text(f'k = "{AWS}"')[0]
    assert AWS not in finding.match and finding.match.startswith("AKIA")


def test_entropy_values():
    assert ls.shannon_entropy("aaaa") == 0
    assert ls.shannon_entropy(RANDOM) > 4.5
