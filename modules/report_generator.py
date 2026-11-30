"""Export an analysis as Markdown or JSON."""
from __future__ import annotations

import json

from utils.helpers import EVIDENCE_LABELS


def to_json(analysis: dict) -> str:
    safe = {k: v for k, v in analysis.items() if k != "spans"}
    return json.dumps(safe, indent=2, ensure_ascii=False)


def to_markdown(analysis: dict) -> str:
    r = analysis["risk"]
    kind = {"url": "URL", "message": "Message", "upi": "UPI ID / payment link"}[analysis["kind"]]
    out = [f"# ZeroTrace Security Report - {kind} analysis",
           f"*Generated: {analysis['generated_at']}*", "",
           "## Submitted input", "```", analysis["input"][:2000], "```", "",
           f"## Risk assessment: **{r['level'].upper()}** ({r['score']}/100)", r["headline"], ""]
    if r.get("score_floor_reason"):
        out += [f"> {r['score_floor_reason']}", ""]
    out += ["## Indicators (grouped by evidence type)"]
    for ev in ("confirmed", "heuristic", "inconclusive", "ai"):
        group = [i for i in analysis["indicators"] if i.get("evidence") == ev]
        if group:
            out += ["", f"### {EVIDENCE_LABELS[ev]}"]
            for i in sorted(group, key=lambda x: -x["weight"]):
                subj = f" _(link: {i['subject']})_" if i.get("subject") else ""
                out.append(f"- **{i['title']}** (+{i['weight']}){subj}: {i['detail']}")
    if not analysis["indicators"]:
        out.append("- None detected.")
    ai = analysis.get("ai", {})
    if ai.get("status") == "ok":
        out += ["", f"## {EVIDENCE_LABELS['ai']} (not a verdict)", ai["text"]]
    out += ["", "## Recommended actions"] + [f"- {x}" for x in analysis["recommendations"]]
    out += ["", "## Checks performed"] + [f"- {c}" for c in analysis.get("checks_run", [])]
    out += ["", "## What this analysis cannot tell you"] + [f"- {x}" for x in analysis["limitations"]]
    att = analysis.get("attestation")
    if att:
        out += ["", "## Attestation", f"Signed with {att['algorithm']} (key `{att['key_id']}`, {att['payload'].get('key_class')} key). "
                "To verify this report, paste the JSON export into ZeroTrace's *Verify a report* box or POST it to `/v1/verify`.",
                f"Signature: `{att['signature'][:44]}...`"]
    return "\n".join(out) + "\n"
