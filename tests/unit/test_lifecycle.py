import datetime

import pytest
from conftest import fixture_text

from release_inventory import lifecycle


def _records():
    recs, _ev = lifecycle.parse_policy(fixture_text("lifecycle", "support_policy.html"))
    return dict((r["branch"], r) for r in recs)


def test_uf_table_only_never_enterprise_dates():
    recs = _records()
    assert set(recs) == {"10.6", "10.2", "9.4", "9.3"}
    # Enterprise table says 10.6 ends 2028-03-01 (no P3); UF final is 2029-03-01.
    assert recs["10.6"]["final_support_end"] == "2029-03-01"
    assert recs["10.6"]["normal_support_end"] == "2028-03-01"
    assert recs["10.6"]["ga_date"] == "2026-03-01"


def test_missing_dates_stay_null_and_formats_parse():
    recs = _records()
    assert recs["9.4"]["final_support_end"] is None  # TBD
    assert recs["9.3"]["final_support_end"] is None  # N/A
    assert recs["9.3"]["normal_support_end"] == "2026-07-24"  # ordinal
    assert recs["9.3"]["ga_date"] == "2024-07-24"  # day-first


def test_exceptions_captured():
    r = _records()["10.2"]
    assert r["final_support_end"] == "2028-07-15"
    assert r["exceptions"] == [{"field": "final_support_end", "raw": "July 15, 2028*"}]
    assert any("FIPS" in n for n in r["exception_notes"])


def test_no_uf_scope_is_an_error_not_a_fallback():
    with pytest.raises(lifecycle.LifecycleError) as exc:
        lifecycle.parse_policy(fixture_text("lifecycle", "enterprise_only.html"))
    assert exc.value.code == "uf_scope_not_found"


REC = {"normal_support_end": "2027-07-15", "final_support_end": "2028-07-15"}


@pytest.mark.parametrize("day,phase", [
    ("2027-07-14", "normal"),
    ("2027-07-15", "normal"),     # inclusive through end date
    ("2027-07-16", "p3_only"),    # normal -> P3 boundary
    ("2028-07-15", "p3_only"),    # inclusive through final date
    ("2028-07-16", "expired"),    # P3 -> expired boundary
])
def test_phase_boundaries(day, phase):
    d = datetime.date.fromisoformat(day)
    assert lifecycle.support_phase(REC, d)[0] == phase


def test_unknown_when_final_missing_after_normal():
    rec = {"normal_support_end": "2026-12-16", "final_support_end": None}
    assert lifecycle.support_phase(rec, datetime.date(2027, 1, 1))[0] == "unknown"
    assert lifecycle.support_phase(None, datetime.date(2027, 1, 1))[0] == "unknown"


def test_warnings_and_timezone_offset():
    assert lifecycle.support_warning(95) is None
    assert lifecycle.support_warning(90) == "within_90_days"
    assert lifecycle.support_warning(45) == "within_60_days"
    assert lifecycle.support_warning(1) == "within_30_days"
    assert lifecycle.support_warning(-1) == "expired"
    # 2028-07-15T20:00Z is already 2028-07-16 at +10:00
    epoch = datetime.datetime(2028, 7, 15, 20, 0, tzinfo=datetime.timezone.utc).timestamp()
    assert lifecycle.local_date(epoch, 0).isoformat() == "2028-07-15"
    assert lifecycle.local_date(epoch, 600).isoformat() == "2028-07-16"
