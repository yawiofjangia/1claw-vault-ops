"""Render rotation reports as Markdown, JSON, and a console summary."""

import json
import os


def render_console(report):
    """Short human summary suitable for stdout / demo-output.txt."""
    lines = []
    source = report.get("source", "live")
    fixture_note = "  [FIXTURE DATA]" if source == "fixture" else ""
    lines.append("1Claw secret watchdog%s" % fixture_note)
    lines.append("=" * (22 + (len(fixture_note) if fixture_note else 0)))
    lines.append("Generated : %s" % report["generated_at"])
    lines.append("Source    : %s" % source)
    lines.append("Threshold : rotate after %d days" % report["rotate_after_days"])
    if report.get("vault_filter"):
        lines.append("Vault     : %s" % report["vault_filter"])
    lines.append("")
    lines.append(
        "Scanned %d secret(s) across %d vault(s); %d flagged."
        % (report["total_secrets"], len(report["vaults_scanned"]),
           report["flagged_count"])
    )
    counts = report.get("priority_counts") or {}
    lines.append(
        "Priority  : CRITICAL=%d  HIGH=%d  MEDIUM=%d  LOW=%d"
        % (counts.get("CRITICAL", 0), counts.get("HIGH", 0),
           counts.get("MEDIUM", 0), counts.get("LOW", 0))
    )
    lines.append("")
    lines.append("Prioritized rotation queue")
    lines.append("-------------------------")
    queue = report.get("rotation_queue") or []
    if not queue:
        lines.append("  (nothing past policy — queue empty)")
    else:
        for i, item in enumerate(queue, 1):
            age = item.get("age_days")
            age_str = "unknown" if age is None else "%dd" % age
            ref = item.get("age_reference") or "?"
            exp = ""
            if item.get("expired"):
                exp = " EXPIRED"
            elif item.get("expires_in_days") is not None:
                exp = " expires_in=%dd" % item["expires_in_days"]
            lines.append(
                "  %d. [%s score=%d] %s :: %s  age=%s (via %s)  v%s%s"
                % (i, item["priority"], item["priority_score"],
                   item.get("vault_name"), item.get("path"),
                   age_str, ref, item.get("version"), exp)
            )
            lines.append("     action: %s" % item["recommended_action"])
            if item.get("reasons"):
                lines.append("     why: %s" % "; ".join(item["reasons"]))
    lines.append("")
    lines.append(
        "Watchdog: %d flagged for rotation." % report["flagged_count"]
    )
    return "\n".join(lines)


def render_markdown(report):
    """Full Markdown rotation report."""
    source = report.get("source", "live")
    fixture_banner = (
        "> **FIXTURE DATA** — this report was generated from labelled demo "
        "fixtures, not a live vault.\n\n"
        if source == "fixture" else ""
    )
    counts = report.get("priority_counts") or {}
    lines = [
        "# 1Claw secret rotation report",
        "",
        fixture_banner.rstrip("\n") if fixture_banner else None,
        "",
        "| Field | Value |",
        "|-------|-------|",
        "| Generated | %s |" % report["generated_at"],
        "| Source | `%s` |" % source,
        "| Rotate after | %d days |" % report["rotate_after_days"],
        "| Vaults scanned | %d |" % len(report["vaults_scanned"]),
        "| Secrets scanned | %d |" % report["total_secrets"],
        "| Flagged | %d |" % report["flagged_count"],
        "| CRITICAL / HIGH / MEDIUM / LOW | %d / %d / %d / %d |" % (
            counts.get("CRITICAL", 0), counts.get("HIGH", 0),
            counts.get("MEDIUM", 0), counts.get("LOW", 0),
        ),
        "",
        "## Prioritized rotation queue",
        "",
    ]
    # Drop None placeholder if no fixture banner
    lines = [ln for ln in lines if ln is not None]

    queue = report.get("rotation_queue") or []
    if not queue:
        lines.append("_Queue empty — no secrets past policy._")
        lines.append("")
    else:
        lines.append(
            "| # | Priority | Score | Vault | Path | Age | Ref | Version "
            "| Expiry | Recommended action |"
        )
        lines.append(
            "|---|----------|-------|-------|------|-----|-----|---------"
            "|--------|--------------------|"
        )
        for i, item in enumerate(queue, 1):
            age = item.get("age_days")
            age_str = "—" if age is None else "%dd" % age
            exp = "EXPIRED" if item.get("expired") else (
                ("%dd left" % item["expires_in_days"])
                if item.get("expires_in_days") is not None else "—"
            )
            lines.append(
                "| %d | **%s** | %d | %s | `%s` | %s | %s | v%s | %s | %s |"
                % (i, item["priority"], item["priority_score"],
                   item.get("vault_name"), item.get("path"),
                   age_str, item.get("age_reference") or "—",
                   item.get("version"), exp, item["recommended_action"])
            )
        lines.append("")
        lines.append("### Reasons")
        lines.append("")
        for i, item in enumerate(queue, 1):
            why = "; ".join(item.get("reasons") or []) or "(none)"
            lines.append(
                "%d. `%s` :: `%s` — %s" % (
                    i, item.get("vault_name"), item.get("path"), why)
            )
        lines.append("")

    lines.append("## Vaults scanned")
    lines.append("")
    for vault in report.get("vaults_scanned") or []:
        lines.append("- `%s` (%s)" % (vault.get("name"), vault.get("id")))
    lines.append("")
    return "\n".join(lines)


def to_json(report, indent=2):
    """JSON-serialisable view (drops all_secrets unless present — keep it)."""
    return json.dumps(report, indent=indent, sort_keys=False) + "\n"


def write_reports(report, out_dir, dry_run=False):
    """Write rotation-report.md + rotation-report.json (+ queue JSON).

    In dry-run mode, returns the paths that *would* be written without
    touching the filesystem.
    """
    os.makedirs(out_dir, exist_ok=True) if not dry_run else None
    md_path = os.path.join(out_dir, "rotation-report.md")
    json_path = os.path.join(out_dir, "rotation-report.json")
    queue_path = os.path.join(out_dir, "rotation-queue.json")

    md_body = render_markdown(report)
    json_body = to_json(report)
    queue_body = to_json({
        "generated_at": report["generated_at"],
        "source": report.get("source"),
        "rotate_after_days": report["rotate_after_days"],
        "queue": report.get("rotation_queue") or [],
    })

    planned = [
        {"path": md_path, "bytes": len(md_body.encode())},
        {"path": json_path, "bytes": len(json_body.encode())},
        {"path": queue_path, "bytes": len(queue_body.encode())},
    ]

    if dry_run:
        return planned, False

    with open(md_path, "w", encoding="utf-8") as f:
        f.write(md_body)
    with open(json_path, "w", encoding="utf-8") as f:
        f.write(json_body)
    with open(queue_path, "w", encoding="utf-8") as f:
        f.write(queue_body)
    return planned, True
