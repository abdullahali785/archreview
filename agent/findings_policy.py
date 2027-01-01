"""Comment policy: fewer, higher-value comments. Deterministic, model-independent.

1. Note findings never get inline threads. REVIEW_NOTES decides where they show:
   folded (default): only when there are no warning/critical findings, in a collapsed
   "Minor notes" section; summary: in the main table; off: never. They are always logged.
2. Same-root-cause merge as a backstop to the prompt: note findings with the same
   category in the same file collapse into one, the others become related symbols.
3. At most MAX_NOTES note findings are shown.
"""
import re

SEV_RANK = {"critical": 0, "warning": 1, "note": 2}
MAX_NOTES = 2
from config import NOTE_MODE  # M8: settings live in config.py (one place)

# The prompt's wording of these rules lives in llm_review.SYSTEM_PROMPT (one place).

# Add to each finding's "properties" in the JSON schema, and to its "required" list.
def related_ids_schema(sent_ids):
    return {"type": "array", "items": {"type": "string", "enum": sorted(sent_ids)}}


def _safe_ident(s):
    return re.sub(r"[^A-Za-z0-9_.]", "", str(s))[:60]


def apply(findings, id_to_symbol):
    """findings: validated list of dicts with symbol_id, severity, category, message,
    fix, optional related_ids. id_to_symbol: {"S1": {"file":..., "symbol":...}}.
    Returns (inline, summary, minor, hidden): inline threads; the main table; note findings
    shown folded; note findings only logged. Each finding gains "related" (names)."""
    out = []
    for f in findings:
        f = dict(f)
        rel = [r for r in (f.get("related_ids") or [])
               if r in id_to_symbol and r != f["symbol_id"]]
        f["related_ids"] = list(dict.fromkeys(rel))
        out.append(f)

    # backstop merge for note findings: same (category, file) -> one finding
    merged, seen = [], {}
    for f in sorted(out, key=lambda x: SEV_RANK.get(x["severity"], 3)):
        if f["severity"] == "note" and f["category"] != "suspicious-instruction":
            key = (f["category"], id_to_symbol.get(f["symbol_id"], {}).get("file"))
            if key in seen:
                host = seen[key]
                for r in [f["symbol_id"]] + f["related_ids"]:
                    if r != host["symbol_id"] and r not in host["related_ids"]:
                        host["related_ids"].append(r)
                continue
            seen[key] = f
        merged.append(f)

    # a symbol already covered as "related" of a kept note finding shouldn't host another
    notes = [f for f in merged if f["severity"] == "note" and f["category"] != "suspicious-instruction"]
    rest = [f for f in merged if f not in notes]

    for f in rest + notes:
        f["related"] = [_safe_ident(id_to_symbol[r]["symbol"]) for r in f["related_ids"]]

    # CHANGED (M7): notes are never thrown away silently; where they show depends on NOTE_MODE.
    # The eval (Nov 17) found every note to be noise, all of them in PRs with nothing else to say.
    shown, minor = [], []
    if NOTE_MODE == "summary":
        shown = notes[:MAX_NOTES]                      # old behaviour: in the main table
    elif NOTE_MODE == "folded" and not rest:
        minor = notes[:MAX_NOTES]                      # nothing serious: folded "minor notes"
    hidden = [f for f in notes if f not in shown and f not in minor]

    inline = [f for f in rest if f["category"] != "suspicious-instruction"]
    summary = rest + shown
    summary.sort(key=lambda x: SEV_RANK.get(x["severity"], 3))
    return inline, summary, minor, hidden


def related_suffix(f):
    """Markdown tail for a finding's message: '(also: `diameter`, `area`)'."""
    names = f.get("related") or []
    return f" (also: {', '.join(f'`{n}`' for n in names)})" if names else ""
