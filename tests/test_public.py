"""Public contract tests for CAN intrusion detection."""

from __future__ import annotations

import pytest

from canids import (
    advance_capture,
    count_rate,
    evaluate_frames,
    match_rule,
    open_capture,
    parse_frame,
    parse_policy,
    parse_rule,
    run_capture,
)

POLICY = {
    "rules": [
        {"id": "exact-256", "arb_id": 256, "mask": 2047, "max_rate": 4, "verdict": "allow"},
        {"id": "exact-512", "arb_id": 512, "mask": 2047, "max_rate": 2, "verdict": "drop"},
    ],
    "window": 10,
}
FRAMES = [
    {"arb_id": 256, "dlc": 2, "data": "0102", "at": 1},
    {"arb_id": 256, "dlc": 0, "data": "", "at": 2},
    {"arb_id": 512, "dlc": 1, "data": "ff", "at": 5},
    {"arb_id": 999, "dlc": 1, "data": "00", "at": 6},
]


def test_rule_and_policy_grammar() -> None:
    rule = parse_rule(POLICY["rules"][0])
    assert rule == POLICY["rules"][0]
    assert parse_rule(dict(POLICY["rules"][0], mask=0))["mask"] == 0
    assert parse_rule(dict(POLICY["rules"][0], id="rule-" + "a" * 15))["id"] == "rule-" + "a" * 15
    for bad in (
        dict(POLICY["rules"][0], arb_id=2048),
        dict(POLICY["rules"][0], arb_id=-1),
        dict(POLICY["rules"][0], mask=2048),
        dict(POLICY["rules"][0], max_rate=0),
        dict(POLICY["rules"][0], max_rate=1001),
        dict(POLICY["rules"][0], max_rate=True),
        dict(POLICY["rules"][0], verdict="deny"),
        dict(POLICY["rules"][0], id="r-"),
        dict(POLICY["rules"][0], id="rule-" + "a" * 16),
        dict(POLICY["rules"][0], extra=1),
    ):
        with pytest.raises(ValueError):
            parse_rule(bad)
    policy = parse_policy(POLICY)
    assert policy["window"] == 10
    assert [rule["id"] for rule in policy["rules"]] == ["exact-256", "exact-512"]
    seven = [dict(POLICY["rules"][0], id="rule-%d" % index) for index in range(7)]
    for bad_policy in (
        {"rules": seven, "window": 10},
        {"rules": [POLICY["rules"][0], dict(POLICY["rules"][0])], "window": 10},
        {"rules": [], "window": 10},
        {"rules": POLICY["rules"], "window": 0},
        {"rules": POLICY["rules"], "window": 61},
        {"rules": POLICY["rules"], "window": 10, "extra": 1},
    ):
        with pytest.raises(ValueError):
            parse_policy(bad_policy)


def test_frame_bounds_and_payload() -> None:
    frame = parse_frame(FRAMES[0])
    assert frame == FRAMES[0]
    assert parse_frame({"arb_id": 0, "dlc": 0, "data": "", "at": 0})["dlc"] == 0
    assert parse_frame({"arb_id": 2047, "dlc": 8, "data": "ff" * 8, "at": 1})["dlc"] == 8
    for bad in (
        {"arb_id": 2048, "dlc": 1, "data": "ff", "at": 1},
        {"arb_id": 256, "dlc": 9, "data": "ff" * 9, "at": 1},
        {"arb_id": 256, "dlc": 2, "data": "ff", "at": 1},
        {"arb_id": 256, "dlc": 1, "data": "FF", "at": 1},
        {"arb_id": 256, "dlc": 1, "data": "zz", "at": 1},
        {"arb_id": 256, "dlc": -1, "data": "", "at": 1},
        {"arb_id": 256, "dlc": 1, "data": "ff", "at": -1},
        {"arb_id": 256, "dlc": 1, "data": "ff"},
    ):
        with pytest.raises(ValueError):
            parse_frame(bad)


def test_mask_matching_and_specificity() -> None:
    policy = parse_policy(
        {
            "rules": [
                {"id": "aaa-broad", "arb_id": 256, "mask": 1792, "max_rate": 9, "verdict": "allow"},
                {"id": "zzz-exact", "arb_id": 256, "mask": 2047, "max_rate": 9, "verdict": "drop"},
            ],
            "window": 10,
        }
    )
    exact = parse_frame({"arb_id": 256, "dlc": 1, "data": "01", "at": 1})
    assert match_rule(policy, exact)["id"] == "zzz-exact"
    near = parse_frame({"arb_id": 257, "dlc": 1, "data": "01", "at": 1})
    assert match_rule(policy, near)["id"] == "aaa-broad"
    far = parse_frame({"arb_id": 1024, "dlc": 1, "data": "01", "at": 1})
    assert match_rule(policy, far) is None
    wildcard = parse_policy(
        {
            "rules": [
                {"id": "aaa-broad", "arb_id": 256, "mask": 1792, "max_rate": 9, "verdict": "allow"},
                {"id": "mmm-any", "arb_id": 0, "mask": 0, "max_rate": 9, "verdict": "alert"},
            ],
            "window": 10,
        }
    )
    assert match_rule(wildcard, parse_frame({"arb_id": 5, "dlc": 0, "data": "", "at": 1}))["id"] == "mmm-any"
    assert match_rule(wildcard, exact)["id"] == "aaa-broad"


def test_rate_window_and_verdicts() -> None:
    policy = parse_policy(POLICY)
    frames = [parse_frame({"arb_id": 256, "dlc": 1, "data": "01", "at": index}) for index in range(1, 6)]
    assert count_rate(frames, frames[-1], 10) == 5
    assert count_rate(frames, frames[0], 10) == 1
    scored = evaluate_frames(frames, policy)
    assert [item["verdict"] for item in scored["frames"]] == [
        "allow",
        "allow",
        "allow",
        "allow",
        "alert",
    ]
    assert scored["alerts"] == 1
    assert scored["frames"][-1]["reason"] == "rate"
    slow = [parse_frame({"arb_id": 256, "dlc": 1, "data": "01", "at": index * 20}) for index in range(5)]
    assert evaluate_frames(slow, policy)["alerts"] == 0
    assert evaluate_frames([parse_frame(item) for item in FRAMES], policy)["alerts"] == 1


def test_capture_stages_and_report() -> None:
    session = open_capture(FRAMES, POLICY)
    assert session["stage"] == "captured"
    with pytest.raises(ValueError):
        advance_capture(session, "matched")
    normalized = advance_capture(session, "normalized")
    with pytest.raises(ValueError):
        advance_capture(normalized, "normalized")
    matched = advance_capture(normalized, "matched")
    assert [rule["id"] if rule else None for rule in matched["matched"]] == [
        "exact-256",
        "exact-256",
        "exact-512",
        None,
    ]
    scored = advance_capture(matched, "scored")
    alerted = advance_capture(scored, "alerted")
    assert alerted["report"] == {
        "frames": 4,
        "alerts": 1,
        "dropped": 1,
        "verdicts": ["allow", "allow", "drop", "alert"],
        "rules": ["exact-256", "exact-256", "exact-512", None],
    }
    assert run_capture(FRAMES, POLICY) == alerted["report"]
    with pytest.raises(ValueError):
        run_capture(FRAMES * 3, POLICY)
    with pytest.raises(ValueError):
        advance_capture(alerted, "alerted")
    assert session["stage"] == "captured"