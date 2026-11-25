"""
IOC Co-occurrence Correlation.

Builds approximate co-occurrence relationships between IOC entries by finding
which entries share the same user/computer context.  Since individual event
row-indices are not stored in IOCEntry (too memory-heavy), correlation is
based on the sets of (user, computer) pairs that appear alongside each IOC.

Public API
----------
correlate_iocs(iocs: dict) -> dict
    Returns {"pairs": [...top-100 pairs...]}
    Each pair: {type_a, value_a, type_b, value_b, shared_context, confidence}
"""

from __future__ import annotations

from itertools import combinations

# IOC types to include in correlation analysis (skip meta keys)
_SKIP_KEYS = frozenset({"summary", "correlation"})

# A context shared by more values than this is skipped (counted in the result).
_MAX_FANOUT = 300
# Pairs kept for the view (strongest first); the total is reported too.
_MAX_PAIRS_SHOWN = 2000


def correlate_iocs(iocs: dict) -> dict:
    """
    Build co-occurrence pairs from shared user/computer context across IOC entries.

    Parameters
    ----------
    iocs : dict
        The IOC dict from ioc_extractor (list[IOCEntry] per type key).

    Returns
    -------
    dict with key "pairs": list of correlation pair dicts, sorted by
    shared_context descending, capped at 100 entries.
    """
    # Step 1: Build a flat list of (type, value, context_frozenset)
    # context = frozenset of (user, computer) tuples that co-occurred with this IOC
    flat: list[tuple[str, str, frozenset]] = []

    for ioc_type, entries in iocs.items():
        if ioc_type in _SKIP_KEYS or not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            value = entry.get("value", "")
            if not value:
                continue
            users = entry.get("users")
            if not isinstance(users, list):
                users = []
            computers = entry.get("computers")
            if not isinstance(computers, list):
                computers = []

            # Context = the events the value was seen in, when known: two
            # values co-occur when they share an event.  Pairing every user
            # with every computer of an IOC invented (user, host) contexts it
            # was never seen in, and linked IOCs that never shared an event
            # (Gemini audit 7-16).  The old contexts remain for entries with
            # no record keys (data from elsewhere).
            rkeys = entry.get("record_keys")
            if isinstance(rkeys, list) and rkeys:
                flat.append((ioc_type, value, frozenset(tuple(k) for k in rkeys)))
                continue
            ctx_pairs: set[tuple[str, str]] = set()
            if users and computers:
                for u in users:
                    for c in computers:
                        ctx_pairs.add((u, c))
            elif users:
                for u in users:
                    ctx_pairs.add((u, ""))
            elif computers:
                for c in computers:
                    ctx_pairs.add(("", c))

            if ctx_pairs:
                flat.append((ioc_type, value, frozenset(ctx_pairs)))

    if len(flat) < 2:
        return {"pairs": [], "total_pairs": 0, "types": sorted({t for t, _v, _c in flat})}

    # Step 2: pairs that share a context, through an index on the contexts.
    # It took IOCs type by type up to 500 a type and 2,000 in all, so on the
    # attack samples 11 of 18 categories were never considered, and kept the
    # top 100 pairs without saying so (Claude audit 4, L5-06).  A context
    # shared by more than _MAX_FANOUT values (a host every IOC was seen on)
    # links everything to everything: it is skipped and counted.
    by_ctx: dict = {}
    for idx, (_t, _v, ctx) in enumerate(flat):
        for c in ctx:
            by_ctx.setdefault(c, []).append(idx)
    shared: dict = {}
    skipped = 0
    for members in by_ctx.values():
        if len(members) < 2:
            continue
        if len(members) > _MAX_FANOUT:
            skipped += 1
            continue
        for a, b in combinations(members, 2):
            if flat[a][0] == flat[b][0] and flat[a][1] == flat[b][1]:
                continue
            key = (a, b) if a < b else (b, a)
            shared[key] = shared.get(key, 0) + 1

    pairs: list[dict] = []
    for (a, b), n in shared.items():
        confidence = "high" if n > 10 else "medium" if n >= 5 else "low"
        pairs.append({
            "type_a":         flat[a][0],
            "value_a":        flat[a][1],
            "type_b":         flat[b][0],
            "value_b":        flat[b][1],
            "shared_context": n,
            "confidence":     confidence,
        })

    # Step 3: strongest first; the total is kept so the view can say how many
    # are not shown.
    pairs.sort(key=lambda p: (-p["shared_context"], p["type_a"], p["value_a"], p["type_b"], p["value_b"]))
    total = len(pairs)
    return {"pairs": pairs[:_MAX_PAIRS_SHOWN], "total_pairs": total,
            "skipped_contexts": skipped, "types": sorted({t for t, _v, _c in flat})}
