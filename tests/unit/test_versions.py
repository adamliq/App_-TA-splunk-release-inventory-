import pytest

from release_inventory import versions


def test_numeric_not_lexical():
    assert versions.compare("10.2.11", "10.2.9") == 1
    assert versions.sort_key("10.2.11") > versions.sort_key("10.2.9")
    assert "10.2.11" < "10.2.9"  # what lexical comparison would get wrong


def test_four_part_greater_than_three_part():
    assert versions.compare("10.6.2.5", "10.6.2") == 1


def test_trailing_zero_sorts_equal_but_strings_differ():
    assert versions.compare("10.6.2.0", "10.6.2") == 0
    assert versions.sort_key("10.6.2.0") == versions.sort_key("10.6.2")


def test_branch_and_sort_key_format():
    assert versions.branch_of("10.6.2.5") == "10.6"
    assert versions.sort_key("9.4.5") == "00009.00004.00005.00000"
    assert versions.normalise_branch("9.2.x") == "9.2"
    assert versions.normalise_branch("10.6") == "10.6"
    assert versions.normalise_branch("garbage") is None


@pytest.mark.parametrize("bad", ["10.6", "10", "10.6.2.5.1", "v10.6.2", "10.6.x", "", None, "1.2.999999"])
def test_rejects_invalid(bad):
    with pytest.raises(versions.VersionError):
        versions.parse_version(bad)
