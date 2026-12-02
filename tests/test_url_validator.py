import pytest

from app.core.url_validator import InvalidRepoURL, ParsedRepo, parse_github_url


@pytest.mark.parametrize(
    "url,owner,name",
    [
        ("https://github.com/OWASP/NodeGoat", "OWASP", "NodeGoat"),
        ("https://github.com/OWASP/NodeGoat/", "OWASP", "NodeGoat"),
        ("https://github.com/OWASP/NodeGoat.git", "OWASP", "NodeGoat"),
        ("  https://github.com/digininja/DVWA\n", "digininja", "DVWA"),
        ("https://github.com/a/b", "a", "b"),
        ("https://github.com/some-org/my_repo.js", "some-org", "my_repo.js"),
        ("https://github.com/octocat/.github", "octocat", ".github"),
    ],
)
def test_valid_urls(url, owner, name):
    parsed = parse_github_url(url)
    assert (parsed.owner, parsed.name) == (owner, name)
    assert parsed.clone_url == f"https://github.com/{owner}/{name}.git"


@pytest.mark.parametrize(
    "url",
    [
        "",
        "   ",
        "github.com/OWASP/NodeGoat",                      # no scheme
        "http://github.com/OWASP/NodeGoat",               # not https
        "ftp://github.com/OWASP/NodeGoat",
        "file:///etc/passwd",
        "ssh://git@github.com/OWASP/NodeGoat",
        "git@github.com:OWASP/NodeGoat.git",
        "git://github.com/OWASP/NodeGoat",
        "https://gitlab.com/OWASP/NodeGoat",              # other host
        "https://evil.com/github.com/OWASP/NodeGoat",
        "https://github.com.evil.com/OWASP/NodeGoat",     # host suffix trick
        "https://www.github.com/OWASP/NodeGoat",
        "https://github.com@evil.com/OWASP/NodeGoat",     # userinfo trick
        "https://user:pw@github.com/OWASP/NodeGoat",
        "https://github.com:8443/OWASP/NodeGoat",         # port
        "https://127.0.0.1/OWASP/NodeGoat",               # SSRF to loopback
        "https://169.254.169.254/latest/meta-data",       # cloud metadata
        "https://localhost/a/b",
        "https://github.com/OWASP",                       # owner only
        "https://github.com/OWASP/NodeGoat/tree/master",  # extra path
        "https://github.com/OWASP/NodeGoat?x=1",          # query
        "https://github.com/OWASP/NodeGoat#readme",       # fragment
        "https://github.com//NodeGoat",
        "https://github.com/OWASP/..",                    # traversal
        "https://github.com/OWASP/.",
        "https://github.com/../NodeGoat",
        "https://github.com/-OWASP/NodeGoat",             # leading hyphen owner
        "https://github.com/OWASP/-NodeGoat",             # option-looking repo
        "https://github.com/OWASP/--upload-pack=touch",   # option injection
        "https://github.com/OWASP/Node Goat",             # whitespace
        "https://github.com/OWASP/NodeGoat;rm -rf /",     # shell metachar
        "https://github.com/OWASP/NodeGoat$(id)",
        "https://github.com/OWASP/NodeGoat`id`",
        "https://github.com/OWASP/NodeGoat|cat",
        "https://github.com/OWASP/NodeGoat\nhttps://evil.com",  # newline injection
        "https://github.com/OWASP/NodeGoat\x00",
        "https://github.com/ÖWASP/NodeGoat",              # non-ASCII
        "https://github.com/" + "a" * 41 + "/repo",       # owner too long
        "https://github.com/owner/" + "r" * 101,          # repo too long
        "javascript:alert(1)",
    ],
)
def test_rejected_urls(url):
    with pytest.raises(InvalidRepoURL):
        parse_github_url(url)


def test_non_string_rejected():
    with pytest.raises(InvalidRepoURL):
        parse_github_url(None)  # type: ignore[arg-type]
    with pytest.raises(InvalidRepoURL):
        parse_github_url(123)  # type: ignore[arg-type]


def test_url_too_long():
    with pytest.raises(InvalidRepoURL):
        parse_github_url("https://github.com/o/" + "a" * 500)


def test_parsed_repo_properties():
    p = ParsedRepo(owner="OWASP", name="NodeGoat")
    assert p.full_name == "OWASP/NodeGoat"
    assert p.key == "owasp/nodegoat"
    assert p.html_url == "https://github.com/OWASP/NodeGoat"
    assert p.clone_url.endswith(".git")


def test_clone_url_is_rebuilt_not_passed_through():
    # Trailing slash and .git are normalised away; output is always canonical.
    assert parse_github_url("https://github.com/a/b.git/").clone_url == "https://github.com/a/b.git"
