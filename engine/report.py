#!/usr/bin/env python3
"""Generate informational and confirmed-vulnerability reports."""

import json
import os
import sys
from datetime import datetime
from pathlib import Path


ROOT = Path(__file__).resolve().parent
STATUS_DIR = ROOT / "output" / ".status"
REPORT_DIR = ROOT / "reports"


def set_status(task):
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    (STATUS_DIR / "report.status").write_text(task, encoding="utf-8")


def read_json(path):
    try:
        value = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return value
    except (json.JSONDecodeError, OSError):
        return None


def parse_json_lines(path):
    entries = []
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                entries.append({"raw": line})
    except OSError:
        pass
    return entries


def collect_tool_outputs():
    outputs = []
    allowed_roots = (ROOT / "output", ROOT / "reports", ROOT / "assets",
                     ROOT / "programs", ROOT / "logs")
    extensions = {".json", ".jsonl", ".txt", ".xml", ".csv", ".log"}
    skip = {".status"}

    for root in allowed_roots:
        if not root.exists():
            continue
        for path in root.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in extensions:
                continue
            if any(part in skip for part in path.parts):
                continue
            if "final_" in path.relative_to(ROOT).parts:
                continue
            rel = str(path.relative_to(ROOT))
            if path.suffix.lower() == ".jsonl":
                data = parse_json_lines(path)
            elif path.suffix.lower() == ".json":
                data = read_json(path)
            else:
                try:
                    data = path.read_text(encoding="utf-8", errors="replace")
                    if len(data) > 2_000_000:
                        data = data[:2_000_000] + "\n[truncated]"
                except OSError:
                    data = None
            outputs.append({
                "path": rel,
                "size": path.stat().st_size,
                "format": path.suffix.lower().lstrip("."),
                "data": data,
            })
    return outputs


def collect_confirmed_vulnerabilities(tool_outputs):
    candidates = []
    seen = set()

    for output in tool_outputs:
        path = output["path"]
        data = output["data"]
        rows = data if isinstance(data, list) else []
        if isinstance(data, dict):
            for key in ("findings", "vulnerabilities", "issues", "results"):
                if isinstance(data.get(key), list):
                    rows = data[key]
                    break

        if path.endswith("nuclei.jsonl"):
            for row in rows:
                if not isinstance(row, dict):
                    continue
                template = (row.get("template-id") or row.get("template")
                            or row.get("name") or "unknown")
                severity = str(row.get("info", {}).get("severity",
                                  row.get("severity", "unknown"))).lower()
                host = row.get("host") or row.get("matched-at") or ""
                key = ("nuclei", template, host)
                if key not in seen:
                    seen.add(key)
                    candidates.append({
                        "source": "nuclei",
                        "type": template,
                        "severity": severity,
                        "target": host,
                        "evidence": row,
                        "confirmed": row.get("confirmed") is True,
                    })

        if "codesec/" in path.replace("\\", "/"):
            for row in rows:
                if not isinstance(row, dict):
                    continue
                severity = str(row.get("severity", row.get("severity_level",
                                                           "unknown"))).lower()
                if severity in ("critical", "high", "medium"):
                    key = ("codesec", row.get("type", row.get("rule", "")),
                           row.get("file", row.get("target", "")))
                    if key not in seen:
                        seen.add(key)
                        candidates.append({
                            "source": "codesec",
                            "type": row.get("type", row.get("rule", "unknown")),
                            "severity": severity,
                            "target": row.get("file", row.get("target", "")),
                            "evidence": row,
                            "confirmed": row.get("confirmed") is True,
                        })
        if path.endswith("FLAGS.json") and isinstance(data, list):
            for row in data:
                if not isinstance(row, dict):
                    continue
                candidate = {
                    "source": row.get("source", "lhfg"),
                    "type": row.get("type", row.get("name", "scanner finding")),
                    "severity": str(row.get("severity", "unknown")).lower(),
                    "target": row.get("target", row.get("host", "")),
                    "evidence": row,
                    "confirmed": row.get("confirmed") is True,
                }
                key = (candidate["source"], candidate["type"], candidate["target"])
                if key not in seen:
                    seen.add(key)
                    candidates.append(candidate)

    for index, finding in enumerate(candidates, 1):
        finding["finding_id"] = f"F{index:04d}"
    confirmed = [finding for finding in candidates if finding["confirmed"]]
    return candidates, confirmed


def markdown_report(informational, candidates, vulnerabilities, run_dir,
                    repositories, programs):
    lines = [
        "# BountyFlow Security Report",
        "",
        f"Generated: {datetime.now().isoformat()}",
        "",
        "## Vulnerability Report",
        "",
        f"Confirmed vulnerabilities: {len(vulnerabilities)}",
        f"Unconfirmed scanner candidates: {len(candidates) - len(vulnerabilities)}",
        "",
    ]
    if not vulnerabilities:
        lines.append("No manually confirmed vulnerabilities are included yet.")
        lines.append("")
    for index, finding in enumerate(vulnerabilities, 1):
        lines.extend([
            f"### {index}. {finding['type']}",
            f"- Source: `{finding['source']}`",
            f"- Severity: `{finding['severity']}`",
            f"- Target: `{finding['target']}`",
            "",
            "```json",
            json.dumps(finding["evidence"], indent=2),
            "```",
            "",
        ])

    lines.extend(["## Unconfirmed Candidates", ""])
    for finding in candidates:
        if finding["confirmed"]:
            continue
        lines.extend([
            f"### {finding['finding_id']}: {finding['type']}",
            f"- Source: `{finding['source']}`",
            f"- Severity: `{finding['severity']}`",
            f"- Target: `{finding['target']}`",
            "- Status: requires manual verification; not report-ready",
            "",
        ])

    lines.extend([
        "## Informational Report",
        "",
        "This section preserves all tool and stage outputs.",
        "",
    ])
    lines.extend(["## Source repositories", ""])
    if not repositories:
        lines.append("No repository links were discovered.")
    for item in repositories:
        lines.append(
            f"- [{item.get('url', 'repository')}]({item.get('url', '')}) "
            f"({item.get('program', 'unknown program')}; "
            f"discovered in `{item.get('source', '')}`)")
    for item in programs:
        source_path = ROOT / item.get("source_folder", "")
        relative = os.path.relpath(source_path, run_dir).replace(os.sep, "/")
        lines.append(
            f"- Program `{item.get('name', 'unknown')}` source folder: "
            f"[source]({relative})")
    lines.append("")
    for output in informational:
        target = ROOT / output["path"]
        relative = os.path.relpath(target, run_dir).replace(os.sep, "/")
        lines.extend([
            f"### [{output['path']}]({relative})",
            f"- Format: `{output['format']}`",
            f"- Size: {output['size']} bytes",
            "",
        ])
    return "\n".join(lines)


def main():
    scope_file = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else (
        ROOT / "assets" / "hackerone_scope.csv")
    set_status("collecting tool outputs")
    tools = collect_tool_outputs()
    candidates, vulnerabilities = collect_confirmed_vulnerabilities(tools)
    confirmed_file = STATUS_DIR / "confirmed_findings.json"
    confirmed_ids = read_json(confirmed_file)
    if not isinstance(confirmed_ids, list):
        confirmed_ids = []
    for finding in candidates:
        if finding["finding_id"] in confirmed_ids:
            finding["confirmed"] = True
    vulnerabilities = [finding for finding in candidates if finding["confirmed"]]
    repository_manifest = read_json(REPORT_DIR / "codesec" / "repositories.json")
    repositories = (
        repository_manifest.get("repositories", [])
        if isinstance(repository_manifest, dict) else []
    )
    programs = (
        repository_manifest.get("programs", [])
        if isinstance(repository_manifest, dict) else []
    )

    run_dir = REPORT_DIR / f"final_{datetime.now():%Y%m%d_%H%M%S}"
    run_dir.mkdir(parents=True, exist_ok=True)

    informational = {
        "timestamp": datetime.now().isoformat(),
        "scope": str(scope_file),
        "output_count": len(tools),
        "repositories": repositories,
        "program_sources": programs,
        "outputs": tools,
    }
    (run_dir / "informational.json").write_text(
        json.dumps(informational, indent=2), encoding="utf-8")
    (run_dir / "vulnerabilities.json").write_text(
        json.dumps({
            "timestamp": datetime.now().isoformat(),
            "confirmed_count": len(vulnerabilities),
            "vulnerabilities": vulnerabilities,
        }, indent=2), encoding="utf-8")
    (run_dir / "candidates.json").write_text(
        json.dumps({"candidate_count": len(candidates),
                    "candidates": candidates}, indent=2), encoding="utf-8")
    (run_dir / "REPORT.md").write_text(
        markdown_report(tools, candidates, vulnerabilities, run_dir,
                        repositories, programs),
        encoding="utf-8")

    set_status(
        f"finished: {len(tools)} outputs, "
        f"{len(vulnerabilities)} confirmed vulnerabilities, "
        f"{len(candidates)} candidates")
    print(
        f"[report] finished: {len(tools)} informational outputs, "
        f"{len(vulnerabilities)} confirmed vulnerabilities, "
        f"{len(candidates)} candidates")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
