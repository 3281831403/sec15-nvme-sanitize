"""NVMe sanitize: request folding, execution plan, progress curve and ticket.

The walk has five phases -- ``request`` -> ``plan`` -> ``execute`` ->
``verify`` -> ``complete``.  The folding helpers raise :class:`ValueError` on
invalid input; :func:`run_sanitize` turns content failures into a rejected
result whose aggregate state is rolled back (empty action and ticket, zero
blocks, ``completed=False``).  Inputs are never mutated and every derived
value is deterministic.
"""

from __future__ import annotations

import hashlib
import hmac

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
MIN_PASSES = 1
MAX_PASSES = 16
MAX_PATTERN = 8
MAX_RANGES = 4
MAX_BLOCKS = 4096
MAX_SAMPLES = 8
MAX_COUNT = 0xFFFF  # 65535: per-segment length ceiling
MAX_LBA = 0xFFFFFFFF  # start addresses render as eight lowercase hex digits
TICKET_DIGEST_LEN = 64  # length of a sha256 hex digest

# Strict policy floors.
STRICT_OVERWRITE_MIN_PASSES = 3
STRICT_BLOCK_ERASE_MIN_BLOCKS = 8

REQUEST_FIELDS = frozenset(
    {"action", "passes", "pattern", "ranges", "samples", "ticket"}
)
CORE_FIELDS = frozenset({"action", "passes", "pattern", "ranges"})
SPAN_FIELDS = frozenset({"start", "count"})


def _plain_int(value):
    """Return True for genuine ints (bool is an int subclass and is rejected)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _bounded_int(value, low, high):
    if not _plain_int(value) or not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _lower_hex(value, limit):
    """Validate a non-empty lowercase ASCII hex string no longer than ``limit``."""
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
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
    """Fold one sanitize request into action, passes, pattern and contiguous spans.

    Only the plan-relevant fields (``action``, ``passes``, ``pattern``,
    ``ranges``) are folded here; ``samples`` and ``ticket`` belong to the
    execute/verify phases and may be absent when folding a bare request.  The
    caller's mapping is never modified.
    """
    if not isinstance(request, dict):
        raise ValueError(ERROR)
    keys = set(request)
    if not CORE_FIELDS.issubset(keys) or not keys.issubset(REQUEST_FIELDS):
        raise ValueError(ERROR)

    action = request["action"]
    if action not in ACTIONS:
        raise ValueError(ERROR)

    passes = _bounded_int(request["passes"], MIN_PASSES, MAX_PASSES)
    # Overwrite takes 1..16 passes; every other action is a single pass.
    if action != "overwrite" and passes != 1:
        raise ValueError(ERROR)

    pattern = request["pattern"]
    if action == "overwrite":
        # Overwrite must carry a non-empty pattern of at most eight lowercase
        # hexadecimal characters.
        _lower_hex(pattern, MAX_PATTERN)
    elif pattern != "":
        # Block erase and crypto erase must not carry a pattern.
        raise ValueError(ERROR)

    raw_spans = request["ranges"]
    if not isinstance(raw_spans, (list, tuple)):
        raise ValueError(ERROR)
    if not 1 <= len(raw_spans) <= MAX_RANGES:
        raise ValueError(ERROR)

    spans = []
    cursor = 0  # first segment must start at LBA 0
    total = 0
    for item in raw_spans:
        if not isinstance(item, dict) or set(item) != SPAN_FIELDS:
            raise ValueError(ERROR)
        start = _bounded_int(item["start"], 0, MAX_LBA)
        count = _bounded_int(item["count"], 1, MAX_COUNT)
        # The intervals tile one contiguous logical range: each start must
        # equal the previous segment's end.  Exact equality rejects both
        # gaps (start > cursor) and overlaps/backward moves (start < cursor),
        # as well as a first segment that does not begin at zero.
        if start != cursor:
            raise ValueError(ERROR)
        cursor = start + count
        total += count
        spans.append((start, count))

    # The aggregate budget is inclusive: a total of exactly MAX_BLOCKS is
    # legal; one block more is not.
    if total > MAX_BLOCKS:
        raise ValueError(ERROR)

    return {
        "action": action,
        "passes": passes,
        "pattern": pattern,
        "spans": spans,
        "blocks": total,
    }


def plan(request):
    """Build the erase plan implied by a sanitize request.

    Planned writes equal ``blocks * passes``.  Block erase runs one pass;
    crypto erase performs no media writes, so both its pass count and its
    write count are zero.
    """
    folded = parse_request(request)
    action = folded["action"]
    blocks = folded["blocks"]
    if action == "overwrite":
        passes = folded["passes"]
        writes = blocks * passes
    elif action == "block_erase":
        passes = 1
        writes = blocks
    else:  # crypto_erase
        passes = 0
        writes = 0
    return {
        "action": action,
        "passes": passes,
        "blocks": blocks,
        "writes": writes,
        "spans": list(folded["spans"]),
    }


def _interval_material(spans):
    """Render spans as ``start:count`` pairs of eight-digit lowercase hex."""
    return ",".join("%08x:%08x" % (start, count) for start, count in spans)


def ticket(request):
    """Return the sha256 ticket digest that binds the whole plan.

    The hashed material is the ``|``-joined sequence::

        nvme-sanitize | action | decimal passes | pattern-or-``-`` | intervals

    Each interval is ``%08x:%08x`` (start, length) and intervals are
    comma-joined.  An empty pattern is rendered as the ``-`` placeholder so
    the ticket still distinguishes actions and pass counts.
    """
    folded = parse_request(request)
    pattern_field = folded["pattern"] if folded["pattern"] else "-"
    material = "|".join(
        (
            "nvme-sanitize",
            folded["action"],
            str(folded["passes"]),
            pattern_field,
            _interval_material(folded["spans"]),
        )
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def curve(samples):
    """Fold progress samples into one strictly increasing completion curve.

    There are 1..8 integer readings in the 0..100 range.  Readings must be
    strictly increasing against the implicit zero baseline (so the first
    reading must be positive and two equal readings are rejected) and the
    final reading must be exactly 100.
    """
    if not isinstance(samples, (list, tuple)):
        raise ValueError(ERROR)
    if not 1 <= len(samples) <= MAX_SAMPLES:
        raise ValueError(ERROR)
    previous = 0
    for sample in samples:
        value = _bounded_int(sample, 0, 100)
        if value <= previous:
            raise ValueError(ERROR)
        previous = value
    if samples[-1] != 100:
        raise ValueError(ERROR)
    return {"samples": list(samples), "steps": len(samples), "complete": True}


def _reject(stage, reason):
    """Build a fail-fast result with every reported aggregate rolled back."""
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "action": "",
        "blocks": 0,
        "ticket": "",
        "completed": False,
    }


def _is_ticket_digest(value):
    return (
        isinstance(value, str)
        and len(value) == TICKET_DIGEST_LEN
        and all(char in HEX for char in value)
    )


def run_sanitize(request, policy=DEFAULT_POLICY):
    """Run the request/plan/execute/verify/complete walk for one request.

    Invalid content stops the walk at the responsible phase and returns a
    rolled-back rejection.  The same request always produces the same result
    and the request mapping is not modified.
    """
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(request, dict) or set(request) != REQUEST_FIELDS:
        raise ValueError(ERROR)

    # Phases request + plan: fold and plan, then apply the strict policy
    # floors (overwrite >= 3 passes; block erase >= 8 blocks).
    try:
        folded = parse_request(request)
        plan(request)
        if policy == "strict":
            if (
                folded["action"] == "overwrite"
                and folded["passes"] < STRICT_OVERWRITE_MIN_PASSES
            ):
                raise ValueError(ERROR)
            if (
                folded["action"] == "block_erase"
                and folded["blocks"] < STRICT_BLOCK_ERASE_MIN_BLOCKS
            ):
                raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("request", "request_invalid")

    # Phase execute: validate the reported progress curve.
    try:
        progress = curve(request["samples"])
    except (ValueError, TypeError):
        return _reject("execute", "progress_invalid")

    # Phase verify: the presented ticket must equal the digest of the plan.
    try:
        expected = ticket(request)
        presented = request["ticket"]
        if not _is_ticket_digest(presented) or not hmac.compare_digest(
            presented, expected
        ):
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("verify", "ticket_mismatch")

    # Phase complete.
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
