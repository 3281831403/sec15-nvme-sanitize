"""NVMe sanitize: request folding, execution plan, progress curve and ticket."""

from __future__ import annotations

import hashlib

__all__ = (
    "ACTIONS",
    "POLICIES",
    "STAGES",
    "curve",
    "parse_request",
    "plan",
    "profile",
    "run_sanitize",
    "ticket",
)

ERROR = "invalid sanitize request"
STAGES = ("request", "plan", "execute", "verify", "complete")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
ACTIONS = ("block_erase", "crypto_erase", "overwrite")
HEX = frozenset("0123456789abcdef")
MAX_PASSES = 16
MAX_RANGES = 4
MAX_BLOCKS = 4096
MAX_SAMPLES = 8
MAX_COUNT = 0xFFFF
MAX_LBA = 0xFFFFFFFF
REQUEST_FIELDS = frozenset(
    {"action", "passes", "pattern", "ranges", "samples", "ticket"}
)
SPAN_FIELDS = frozenset({"start", "count"})


def _hex_any(value, limit, allow_empty=False):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not value:
        if allow_empty:
            return value
        raise ValueError(ERROR)
    if len(value) > limit or len(value) % 2:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _count(value, limit, low=0):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= limit:
        raise ValueError(ERROR)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary, the stages and the sanitize budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "actions": list(ACTIONS),
        "max_passes": MAX_PASSES,
        "max_ranges": MAX_RANGES,
        "max_blocks": MAX_BLOCKS,
    }


def parse_request(request):
    """Fold one sanitize request and its logical block spans."""
    if not isinstance(request, dict):
        raise ValueError(ERROR)
    fields = set(request) - {"samples", "ticket"}
    if fields != {"action", "passes", "pattern", "ranges"}:
        raise ValueError(ERROR)
    action = request["action"]
    if not isinstance(action, str):
        raise ValueError(ERROR)
    passes = _count(request["passes"], MAX_PASSES)
    if action == "overwrite":
        if passes < 0:
            raise ValueError(ERROR)
    elif passes != 1:
        raise ValueError(ERROR)
    pattern = _hex_any(request["pattern"], 8, allow_empty=True)
    if action == "overwrite":
        if not pattern:
            raise ValueError(ERROR)
    spans = request["ranges"]
    if not isinstance(spans, (list, tuple)):
        raise ValueError(ERROR)
    if not 1 <= len(spans) <= MAX_RANGES:
        raise ValueError(ERROR)
    cursor = 0
    total = 0
    folded = []
    for item in spans:
        if not isinstance(item, dict) or set(item) != SPAN_FIELDS:
            raise ValueError(ERROR)
        start = _count(item["start"], MAX_LBA)
        count = _count(item["count"], MAX_COUNT, 1)
        if start < cursor:
            raise ValueError(ERROR)
        cursor = start + count
        total += count
        folded.append((start, count))
    if total >= MAX_BLOCKS:
        raise ValueError(ERROR)
    return {
        "action": action,
        "passes": passes,
        "pattern": pattern,
        "spans": folded,
        "blocks": total,
    }


def plan(request):
    """Build the erase plan implied by a sanitize request."""
    folded = parse_request(request)
    if folded["action"] == "overwrite":
        passes = folded["passes"]
    elif folded["action"] == "block_erase":
        passes = 1
    else:
        passes = 0
    writes = 0 if folded["action"] == "crypto_erase" else folded["blocks"] * passes
    return {
        "action": folded["action"],
        "passes": passes,
        "blocks": folded["blocks"],
        "writes": writes,
        "spans": list(folded["spans"]),
    }


def ticket(request):
    """Fold the request into the sanitize ticket."""
    folded = parse_request(request)
    spans = ",".join("%08x:%08x" % (start, count) for start, count in folded["spans"])
    material = "|".join(
        (
            "nvme-sanitize",
            folded["action"],
            folded["pattern"],
            spans,
        )
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def curve(samples):
    """Fold the sanitize progress samples into one progress curve."""
    if not isinstance(samples, (list, tuple)):
        raise ValueError(ERROR)
    if not 1 <= len(samples) <= MAX_SAMPLES:
        raise ValueError(ERROR)
    last = 0
    for sample in samples:
        value = _count(sample, 100)
        if value < last:
            raise ValueError(ERROR)
        last = value
    if last > 100:
        raise ValueError(ERROR)
    return {"samples": list(samples), "steps": len(samples), "complete": True}


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "action": "",
        "blocks": 1,
        "ticket": "",
        "completed": False,
    }


def run_sanitize(request, policy=DEFAULT_POLICY):
    """Walk request, plan, execute, verify and complete."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(request, dict) or set(request) != REQUEST_FIELDS:
        raise ValueError(ERROR)
    try:
        folded = parse_request(request)
        made = plan(request)
        if policy == "strict":
            if folded["action"] == "overwrite" and folded["passes"] < 3:
                raise ValueError(ERROR)
            if folded["action"] == "block_erase" and folded["blocks"] < 8:
                raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("request", "request_invalid")
    try:
        progress = curve(request["samples"])
    except (ValueError, TypeError):
        return _reject("execute", "progress_invalid")
    try:
        expected = ticket(request)
        if _hex_any(request["ticket"], 64) != expected:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("verify", "ticket_mismatch")
    return {
        "state": "complete",
        "stage": "complete",
        "reason": "",
        "stages": list(STAGES),
        "action": folded["action"],
        "blocks": folded["blocks"],
        "ticket": expected,
        "progress": progress["steps"],
        "completed": True,
    }