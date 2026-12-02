"""Render access-review reports as Markdown, JSON, and a console summary."""

import json
import os


def build_report(picture, analysis):
    """Merge access picture + violation analysis into one report document."""
    return {
        "generated_at": picture["generated_at"],
        "source": picture.get("source", "live"),
        "vault_filter": picture.get("vault_filter"),
        "dormant_after_days": analysis["dormant_after_days"],
        "totals": {
            "vaults": len(picture.get("vaults") or []),
            "secrets": picture.get("total_secrets", 0),
            "principals": picture.get("total_principals", 0),
            "grants": picture.get("total_grants", 0),
            "violations": analysis["violation_count"],
        },
        "severity_counts": analysis["severity_counts"],
        "kind_counts": analysis["kind_counts"],
        "vaults": picture.get("vaults") or [],
        "principals": picture.get("principals") or [],
        "secrets": picture.get("secrets") or [],
        "grants": picture.get("grants") or [],
        "access_matrix": picture.get("access_matrix") or [],
        "violations": analysis["violations"],
        "signoff_checklist": analysis["signoff_checklist"],
        "collector_notes": picture.get("collector_notes") or [],
        "audit_event_count": len(picture.get("audit_events") or []),
    }


def render_console(report):
    """Short human summary suitable for stdout / demo-output.txt."""
    lines = []
    source = report.get("source", "live")
    fixture_note = "  [FIXTURE DATA]" if source == "fixture" else ""
    lines.append("1Claw access review%s" % fixture_note)
    lines.append("=" * (20 + (len(fixture_note) if fixture_note else 0)))
    lines.append("Generated : %s" % report["generated_at"])
    lines.append("Source    : %s" % source)
    lines.append(
        "Dormant   : unused >= %d days" % report["dormant_after_days"]
    )
    if report.get("vault_filter"):
        lines.append("Vault     : %s" % report["vault_filter"])
    lines.append("")

    t = report["totals"]
    lines.append(
        "Picture   : %d vault(s), %d secret(s), %d principal(s), %d grant(s)"
        % (t["vaults"], t["secrets"], t["principals"], t["grants"])
    )
    counts = report.get("severity_counts") or {}
    lines.append(
        "Violations: %d  (CRITICAL=%d HIGH=%d MEDIUM=%d LOW=%d)"
        % (
            t["violations"],
            counts.get("CRITICAL", 0),
            counts.get("HIGH", 0),
            counts.get("MEDIUM", 0),
            counts.get("LOW", 0),
        )
    )
    kinds = report.get("kind_counts") or {}
    lines.append(
        "By kind   : over_broad=%d  dormant=%d  prod_by_nonprod=%d"
        % (
            kinds.get("over_broad", 0),
            kinds.get("dormant", 0),
            kinds.get("prod_by_nonprod", 0),
        )
    )
    lines.append("")

    lines.append("Who can reach what")
    lines.append("------------------")
    matrix = report.get("access_matrix") or []
    if not matrix:
        lines.append("  (no grants / access evidence)")
    else:
        for row in matrix:
            paths = row.get("paths") or []
            path_str = ", ".join(paths) if paths else "(none)"
            if len(path_str) > 72:
                path_str = path_str[:69] + "..."
            lines.append(
                "  %s [%s/%s] -> %s :: %s  (last_used=%s)"
                % (
                    row.get("principal_name"),
                    row.get("principal_kind"),
                    row.get("principal_environment"),
                    row.get("vault_name"),
                    path_str,
                    row.get("last_used_at") or "never",
                )
            )
    lines.append("")

    lines.append("Least-privilege violations")
    lines.append("--------------------------")
    violations = report.get("violations") or []
    if not violations:
        lines.append("  (none — clean review)")
    else:
        for i, v in enumerate(violations, 1):
            lines.append(
                "  %d. [%s %s] %s"
                % (i, v["severity"], v["kind"], v["summary"])
            )
            lines.append("     action: %s" % v["recommended_action"])
    lines.append("")

    lines.append("Sign-off checklist (%d item(s))" % len(report.get("signoff_checklist") or []))
    lines.append("-------------------------------")
    for item in report.get("signoff_checklist") or []:
        lines.append(
            "  [ ] %s  %s — %s"
            % (item["id"], item["severity"], item["summary"])
        )
    if not report.get("signoff_checklist"):
        lines.append("  (nothing to sign off)")
    lines.append("")

    if report.get("collector_notes"):
        lines.append("Collector notes")
        lines.append("---------------")
        for note in report["collector_notes"]:
            lines.append("  - %s" % note)
        lines.append("")

    lines.append(
        "Review: %d violation(s) need owner sign-off."
        % report["totals"]["violations"]
    )
    return "\n".join(lines)


def render_markdown(report):
    """Full Markdown access-review report with checklist."""
    source = report.get("source", "live")
    fixture_banner = (
        "> **FIXTURE DATA** — this report was generated from labelled demo "
        "fixtures, not a live vault.\n"
        if source == "fixture" else ""
    )
    counts = report.get("severity_counts") or {}
    kinds = report.get("kind_counts") or {}
    t = report["totals"]

    lines = [
        "# 1Claw access-review report",
        "",
    ]
    if fixture_banner:
        lines.append(fixture_banner.rstrip("\n"))
        lines.append("")
    lines.extend([
        "| Field | Value |",
        "|-------|-------|",
        "| Generated | %s |" % report["generated_at"],
        "| Source | `%s` |" % source,
        "| Dormant after | %d days |" % report["dormant_after_days"],
        "| Vaults | %d |" % t["vaults"],
        "| Secrets | %d |" % t["secrets"],
        "| Principals | %d |" % t["principals"],
        "| Grants | %d |" % t["grants"],
        "| Violations | %d |" % t["violations"],
        "| CRITICAL / HIGH / MEDIUM / LOW | %d / %d / %d / %d |" % (
            counts.get("CRITICAL", 0), counts.get("HIGH", 0),
            counts.get("MEDIUM", 0), counts.get("LOW", 0),
        ),
        "| over_broad / dormant / prod_by_nonprod | %d / %d / %d |" % (
            kinds.get("over_broad", 0), kinds.get("dormant", 0),
            kinds.get("prod_by_nonprod", 0),
        ),
        "",
        "## Access matrix (who → what)",
        "",
    ])

    matrix = report.get("access_matrix") or []
    if not matrix:
        lines.append("_No grants or access evidence._")
        lines.append("")
    else:
        lines.append(
            "| Principal | Kind | Env | Vault | Paths | Last used |"
        )
        lines.append(
            "|-----------|------|-----|-------|-------|-----------|"
        )
        for row in matrix:
            paths = ", ".join("`%s`" % p for p in (row.get("paths") or [])) or "—"
            lines.append(
                "| %s | %s | %s | %s | %s | %s |"
                % (
                    row.get("principal_name"),
                    row.get("principal_kind"),
                    row.get("principal_environment"),
                    row.get("vault_name"),
                    paths,
                    row.get("last_used_at") or "never",
                )
            )
        lines.append("")

    lines.append("## Least-privilege violations")
    lines.append("")
    violations = report.get("violations") or []
    if not violations:
        lines.append("_None — clean review._")
        lines.append("")
    else:
        lines.append(
            "| # | Severity | Kind | Principal | Vault | Why | Action |"
        )
        lines.append(
            "|---|----------|------|-----------|-------|-----|--------|"
        )
        for i, v in enumerate(violations, 1):
            lines.append(
                "| %d | **%s** | `%s` | %s | %s | %s | %s |"
                % (
                    i, v["severity"], v["kind"],
                    v.get("principal_name"), v.get("vault_name"),
                    v.get("why"), v.get("recommended_action"),
                )
            )
        lines.append("")

    lines.append("## Sign-off checklist")
    lines.append("")
    lines.append(
        "Owner: work top-down. Tick each box after remediating or accepting risk."
    )
    lines.append("")
    checklist = report.get("signoff_checklist") or []
    if not checklist:
        lines.append("- [x] No open items.")
        lines.append("")
    else:
        for item in checklist:
            lines.append(
                "- [ ] **%s** `%s` / %s — %s"
                % (item["id"], item["severity"], item["kind"], item["summary"])
            )
            lines.append("  - Action: %s" % item["recommended_action"])
        lines.append("")

    if report.get("collector_notes"):
        lines.append("## Collector notes")
        lines.append("")
        for note in report["collector_notes"]:
            lines.append("- %s" % note)
        lines.append("")

    lines.append("## Principals")
    lines.append("")
    for p in report.get("principals") or []:
        lines.append(
            "- `%s` (%s, env=%s, role=%s)"
            % (p.get("name"), p.get("kind"), p.get("environment"), p.get("role"))
        )
    lines.append("")
    return "\n".join(lines)


def to_json(report, indent=2):
    return json.dumps(report, indent=indent, sort_keys=False) + "\n"


def write_reports(report, out_dir, dry_run=False):
    """Write access-review.md + .json + signoff-checklist.json.

    In dry-run mode, returns the paths that *would* be written without
    touching the filesystem.
    """
    if not dry_run:
        os.makedirs(out_dir, exist_ok=True)

    md_path = os.path.join(out_dir, "access-review.md")
    json_path = os.path.join(out_dir, "access-review.json")
    checklist_path = os.path.join(out_dir, "signoff-checklist.json")

    md_body = render_markdown(report)
    json_body = to_json(report)
    checklist_body = to_json({
        "generated_at": report["generated_at"],
        "source": report.get("source"),
        "dormant_after_days": report["dormant_after_days"],
        "checklist": report.get("signoff_checklist") or [],
    })

    planned = [
        {"path": md_path, "bytes": len(md_body.encode())},
        {"path": json_path, "bytes": len(json_body.encode())},
        {"path": checklist_path, "bytes": len(checklist_body.encode())},
    ]

    if dry_run:
        return planned, False

    with open(md_path, "w", encoding="utf-8") as f:
        f.write(md_body)
    with open(json_path, "w", encoding="utf-8") as f:
        f.write(json_body)
    with open(checklist_path, "w", encoding="utf-8") as f:
        f.write(checklist_body)
    return planned, True
