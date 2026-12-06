"""Public smoke tests for the NVMe sanitize exercise."""

from __future__ import annotations

import hashlib

import pytest

from nvmesan import (
    STAGES,
    curve,
    parse_request,
    profile,
    run_sanitize,
    ticket,
)

PATTERN = "deadbeef"
SPANS = [(0, 4), (4, 4)]


def spans_of(ranges):
    folded = []
    for item in ranges:
        if isinstance(item, dict):
            folded.append(dict(item))
        else:
            folded.append({"start": item[0], "count": item[1]})
    return folded


def request(action="crypto_erase", passes=1, pattern="", ranges=None, samples=(1, 100)):
    return {
        "action": action,
        "passes": passes,
        "pattern": pattern,
        "ranges": spans_of(SPANS if ranges is None else ranges),
        "samples": list(samples),
        "ticket": "",
    }


def expected_ticket(action, passes, pattern, spans=SPANS):
    joined = ",".join("%08x:%08x" % (start, count) for start, count in spans)
    material = "|".join(
        ("nvme-sanitize", action, "%d" % passes, pattern or "-", joined)
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def test_profile_and_request_fields():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["actions"] == ["block_erase", "crypto_erase", "overwrite"]
    assert prof["max_blocks"] == 4096
    folded = parse_request(request())
    assert folded["blocks"] == 8 and folded["spans"] == [(0, 4), (4, 4)]
    with pytest.raises(ValueError):
        parse_request(request(action="format"))
    with pytest.raises(ValueError):
        parse_request(request(action="crypto_erase", pattern=PATTERN))
    with pytest.raises(ValueError):
        parse_request(request(action="overwrite", passes=2, pattern=""))


def test_spans_must_be_contiguous():
    assert parse_request(request(ranges=[(0, 4096)]))["blocks"] == 4096
    with pytest.raises(ValueError):
        parse_request(request(ranges=[(0, 4), (5, 4)]))
    with pytest.raises(ValueError):
        parse_request(request(ranges=[(4, 4), (0, 4)]))
    with pytest.raises(ValueError):
        parse_request(request(ranges=[(0, 4096), (4096, 1)]))


def test_ticket_binds_the_plan():
    assert ticket(request()) == expected_ticket("crypto_erase", 1, "")
    assert ticket(request(action="block_erase")) == expected_ticket("block_erase", 1, "")
    assert ticket(request(action="overwrite", passes=3, pattern=PATTERN)) == expected_ticket(
        "overwrite", 3, PATTERN
    )


def test_progress_curve_rules():
    folded = curve([1, 50, 100])
    assert folded["complete"] is True and folded["steps"] == 3
    assert curve([100])["steps"] == 1
    with pytest.raises(ValueError):
        curve([10, 10, 100])
    with pytest.raises(ValueError):
        curve([1, 99])
    with pytest.raises(ValueError):
        curve([0, 100])


def test_sanitize_completes():
    payload = request()
    payload["ticket"] = expected_ticket("crypto_erase", 1, "")
    out = run_sanitize(payload)
    assert out["state"] == "complete" and out["completed"] is True
    assert out["stages"] == list(STAGES) and out["blocks"] == 8
    assert out["action"] == "crypto_erase" and out["progress"] == 2