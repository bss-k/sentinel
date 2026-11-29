import pytest

from sentinel.fakes import advisory
from sentinel.osv import Advisory, Range
from sentinel.semver import applicable_fix, is_prerelease, parse, range_fix


@pytest.mark.parametrize(
    "lower, higher",
    [
        ("1.0.0", "1.0.1"),
        ("1.9.0", "1.10.0"),
        ("1.0.0-alpha", "1.0.0"),
        ("1.0.0-alpha", "1.0.0-alpha.1"),
        ("1.0.0-alpha.1", "1.0.0-alpha.beta"),
        ("1.0.0-beta.2", "1.0.0-beta.11"),
        ("1.0.0-rc.1", "1.0.0"),
    ],
)
def test_precedence(lower, higher):
    assert parse(lower) < parse(higher)


def test_build_metadata_ignored_and_invalid_rejected():
    assert parse("1.2.3+build.5") == parse("1.2.3")
    assert parse("1.2") is None and parse("01.2.3") is None and parse("latest") is None
    assert is_prerelease("2.0.0-rc.1") and not is_prerelease("2.0.0")


QS_RANGES = Range.model_validate(
    {
        "type": "SEMVER",
        "events": [
            {"introduced": "6.7.0"},
            {"fixed": "6.7.3"},
            {"introduced": "0"},
            {"fixed": "6.2.4"},
            {"introduced": "6.8.0"},
            {"fixed": "6.8.3"},
        ],
    }
)


@pytest.mark.parametrize(
    "installed, expected",
    [
        ("6.7.0", (True, "6.7.3")),
        ("6.7.2", (True, "6.7.3")),
        ("6.7.3", (False, None)),
        ("6.1.0", (True, "6.2.4")),
        ("6.5.0", (False, None)),
        ("6.8.1", (True, "6.8.3")),
        ("7.0.0", (False, None)),
    ],
)
def test_range_fix_picks_release_line(installed, expected):
    assert range_fix(QS_RANGES, installed) == expected


def test_last_affected_without_fix():
    rng = Range.model_validate(
        {"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"last_affected": "1.4.0"}]}
    )
    assert range_fix(rng, "1.4.0") == (True, None)
    assert range_fix(rng, "1.5.0") == (False, None)


def test_unparseable_or_git_ranges_are_not_guessed():
    git = Range.model_validate({"type": "GIT", "events": [{"introduced": "abc"}]})
    assert range_fix(git, "1.0.0") == (False, None)
    bad = Range.model_validate({"type": "SEMVER", "events": [{"introduced": "x.y"}]})
    assert range_fix(bad, "1.0.0") == (False, None)
    assert range_fix(QS_RANGES, "not-a-version") == (False, None)


def test_applicable_fix_matches_package():
    adv = Advisory.from_osv(advisory("GHSA-1", "lodash", "4.17.21"))
    assert applicable_fix(adv, "lodash", "4.17.20") == "4.17.21"
    assert applicable_fix(adv, "lodash", "4.17.21") is None
    assert applicable_fix(adv, "underscore", "4.17.20") is None


def test_affects_checks_every_range_and_listed_version():
    from sentinel.osv import Advisory

    adv = Advisory.from_osv(
        {
            "id": "GHSA-x",
            "affected": [
                {
                    "package": {"ecosystem": "npm", "name": "qs"},
                    "ranges": [
                        {"type": "SEMVER", "events": [{"introduced": "6.7.0"}, {"fixed": "6.7.3"}]},
                        {"type": "SEMVER", "events": [{"introduced": "6.9.0"}, {"fixed": "6.9.7"}]},
                    ],
                    "versions": ["5.0.0"],
                }
            ],
        }
    )
    from sentinel.semver import affects

    assert (
        affects(adv, "qs", "6.7.1") and affects(adv, "qs", "6.9.6") and affects(adv, "qs", "5.0.0")
    )
    assert not affects(adv, "qs", "6.8.0") and not affects(adv, "qs", "6.7.3")
    assert not affects(adv, "other", "6.7.1")
