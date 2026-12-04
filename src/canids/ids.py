"""CAN intrusion detection: arbitration ids, masks, rate windows, verdicts and
the staged capture.

A capture walks ``captured -> normalized -> matched -> scored -> alerted``.
"""

from __future__ import annotations

import copy
import string

STAGES = ("captured", "normalized", "matched", "scored", "alerted")
VERDICTS = ("allow", "alert", "drop")
VERDICT_RANK = {"allow": 0, "alert": 1, "drop": 2}
MAX_ID = 2047
MAX_RULES = 6
MAX_FRAMES = 8
MAX_WINDOW = 60
MAX_RATE = 1000
MAX_DLC = 8

_LOWER = set(string.ascii_lowercase)
_SLUG = _LOWER | set(string.digits) | {"-"}
_HEX = set(string.digits) | set("abcdef")


def _slug(text, minimum, maximum, what):
    if not isinstance(text, str) or not minimum <= len(text) <= maximum:
        raise ValueError("%s must be %d to %d characters" % (what, minimum, maximum))
    if text[0] not in _LOWER:
        raise ValueError("%s must start with a letter" % what)
    if text[-1] == "-":
        raise ValueError("%s may not end with a dash" % what)
    if any(char not in _SLUG for char in text):
        raise ValueError("%s characters are not allowed" % what)
    return text


def _integer(value, minimum, maximum, what):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("%s must be an integer" % what)
    if not minimum <= value <= maximum:
        raise ValueError("%s must be %d to %d" % (what, minimum, maximum))
    return value


def _bits(value):
    return bin(value).count("1")


def parse_rule(raw):
    """Validate one detection rule."""
    if not isinstance(raw, dict):
        raise ValueError("rules are mappings")
    if set(raw) - {"id", "arb_id", "mask", "max_rate", "verdict"}:
        raise ValueError("rule has unknown fields")
    rule_id = _slug(raw.get("id"), 3, 20, "rule id")
    arb_id = _integer(raw.get("arb_id"), 0, MAX_ID, "arbitration id")
    mask = _integer(raw.get("mask"), 0, MAX_ID, "mask")
    max_rate = _integer(raw.get("max_rate"), 1, MAX_RATE, "rate ceiling")
    verdict = raw.get("verdict")
    if verdict not in VERDICTS:
        raise ValueError("verdict is not supported")
    return {"id": rule_id, "arb_id": arb_id, "mask": mask, "max_rate": max_rate, "verdict": verdict}


def parse_policy(raw):
    """Validate one detection policy."""
    if not isinstance(raw, dict):
        raise ValueError("policies are mappings")
    if set(raw) - {"rules", "window"}:
        raise ValueError("policy has unknown fields")
    raw_rules = raw.get("rules")
    if not isinstance(raw_rules, (list, tuple)) or not 1 <= len(raw_rules) <= MAX_RULES:
        raise ValueError("policies carry one to six rules")
    rules = []
    identifiers = []
    for item in raw_rules:
        rule = parse_rule(item)
        if rule["id"] in identifiers:
            raise ValueError("rule ids must be unique")
        identifiers.append(rule["id"])
        rules.append(rule)
    window = _integer(raw.get("window"), 1, MAX_WINDOW, "window")
    return {"rules": rules, "window": window}


def parse_frame(raw):
    """Validate one captured CAN frame."""
    if not isinstance(raw, dict):
        raise ValueError("frames are mappings")
    if set(raw) - {"arb_id", "dlc", "data", "at"}:
        raise ValueError("frame has unknown fields")
    arb_id = _integer(raw.get("arb_id"), 0, MAX_ID, "arbitration id")
    dlc = _integer(raw.get("dlc"), 0, MAX_DLC, "dlc")
    data = raw.get("data")
    if not isinstance(data, str):
        raise ValueError("frame data are strings")
    if any(char not in _HEX for char in data):
        raise ValueError("frame data are lowercase hexadecimal")
    if len(data) != 2 * dlc:
        raise ValueError("frame data length must be twice the dlc")
    at = _integer(raw.get("at"), 0, 4102444800, "frame time")
    return {"arb_id": arb_id, "dlc": dlc, "data": data, "at": at}


def match_rule(policy, frame):
    """Pick the most specific matching rule, breaking ties by rule id.

    A rule matches when every mask-selected bit agrees between the frame
    arbitration id and the rule arbitration id:
    ``(frame_id & mask) == (rule_id & mask)``.  Among several matches the
    rule whose mask has the most set bits wins; equal specificity is broken
    by the lexicographically smallest rule id.  No match returns ``None``.
    """
    if not isinstance(policy, dict) or "rules" not in policy:
        raise ValueError("policies must be compiled before matching")
    frame_id = frame["arb_id"]
    candidates = []
    for rule in policy["rules"]:
        mask = rule["mask"]
        if (frame_id & mask) == (rule["arb_id"] & mask):
            candidates.append(rule)
    if not candidates:
        return None
    return min(candidates, key=lambda rule: (-_bits(rule["mask"]), rule["id"]))


def count_rate(frames, frame, window):
    """Count frames of the same arbitration id inside the look back window.

    Only frames at or before ``frame``'s timestamp and no older than
    ``window`` seconds before it count, so the rate window is a real
    time-based sliding look back rather than "ever seen in history".
    """
    anchor = frame["at"]
    lower_bound = anchor - window
    total = 0
    for other in frames:
        if other["arb_id"] != frame["arb_id"]:
            continue
        if lower_bound <= other["at"] <= anchor:
            total += 1
    return total


def evaluate_frames(frames, policy):
    """Score every frame against its rule and the rate window."""
    if not isinstance(frames, (list, tuple)):
        raise ValueError("frames are a list")
    if not isinstance(policy, dict) or "window" not in policy:
        raise ValueError("policies must be compiled before scoring")
    scored = []
    for index, frame in enumerate(frames):
        rule = match_rule(policy, frame)
        if rule is None:
            scored.append(
                {"index": index, "arb": frame["arb_id"], "verdict": "alert", "reason": "unmatched", "rule": None}
            )
            continue
        rate = count_rate(frames, frame, policy["window"])
        if rate > rule["max_rate"]:
            verdict = "alert"
            reason = "rate"
        else:
            verdict = rule["verdict"]
            reason = "rule"
        scored.append(
            {"index": index, "arb": frame["arb_id"], "verdict": verdict, "reason": reason, "rule": rule["id"]}
        )
    alerts = sum(1 for item in scored if item["verdict"] == "alert")
    dropped = sum(1 for item in scored if item["verdict"] == "drop")
    return {"frames": scored, "alerts": alerts, "dropped": dropped}


def open_capture(frames, policy):
    """Open a capture in the captured stage."""
    if not isinstance(frames, (list, tuple)) or not isinstance(policy, dict):
        raise ValueError("captures take frames and a policy")
    return {
        "stage": "captured",
        "input_frames": copy.deepcopy(list(frames)),
        "input_policy": copy.deepcopy(policy),
        "frames": None,
        "policy": None,
        "matched": None,
        "scored": None,
        "report": None,
    }


def advance_capture(session, stage):
    """Move a capture exactly one stage forward and return the new session."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live capture")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("captures advance exactly one stage at a time")
    state = copy.deepcopy(session)
    if stage == "normalized":
        if len(state["input_frames"]) > MAX_FRAMES:
            raise ValueError("captures hold at most eight frames")
        state["policy"] = parse_policy(state["input_policy"])
        state["frames"] = [parse_frame(item) for item in state["input_frames"]]
    elif stage == "matched":
        if state["frames"] is None:
            raise ValueError("frames must be normalized before matching")
        state["matched"] = [match_rule(state["policy"], frame) for frame in state["frames"]]
    elif stage == "scored":
        if state["matched"] is None:
            raise ValueError("frames must be matched before scoring")
        state["scored"] = evaluate_frames(state["frames"], state["policy"])
    else:
        if state["scored"] is None:
            raise ValueError("frames must be scored before alerts")
        state["report"] = {
            "frames": len(state["frames"]),
            "alerts": state["scored"]["alerts"],
            "dropped": state["scored"]["dropped"],
            "verdicts": [item["verdict"] for item in state["scored"]["frames"]],
            "rules": [item["rule"] for item in state["scored"]["frames"]],
        }
    state["stage"] = stage
    return state


def run_capture(frames, policy):
    """Normalize, match, score and alert one capture in a single call."""
    session = open_capture(frames, policy)
    for stage in ("normalized", "matched", "scored", "alerted"):
        session = advance_capture(session, stage)
    return dict(session["report"])