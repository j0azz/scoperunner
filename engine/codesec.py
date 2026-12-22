#!/usr/bin/env python3
"""
Code security orchestration.

Discovers repository links in scope and recon output, creates a source/
directory per program, clones repositories when possible, and invokes attached
language analyzers through a stable environment/CLI contract.

Contract for attached scripts:
  python script.py <source-folder> <report-json>
Environment variables:
  SOURCE_DIR, REPO_URL, OUTPUT_DIR, LANGUAGE, PROGRAM
"""

import json
import argparse
import os
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from tooling import run_tool


ENGINE_DIR = Path(__file__).resolve().parent
ROOT = ENGINE_DIR
STATUS_DIR = ROOT / "output" / ".status"
OUT_DIR = ROOT / "reports" / "codesec"
PROGRAMS_DIR = ROOT / "programs"
REPO_PATTERN = re.compile(
    r"https?://(?:github\.com|gitlab\.com|bitbucket\.org)/[A-Za-z0-9_.-]+/"
    r"[A-Za-z0-9_.-]+(?:\.git)?",
    re.IGNORECASE,
)
TEAM_PATTERN = re.compile(r"/teams/([^/]+)/", re.IGNORECASE)
RESUME = os.environ.get("BOUNTYFLOW_RESUME") == "1"


def set_status(task, subtask=None, status=None):
    STATUS_DIR.mkdir(parents=True, exist_ok=True)
    (STATUS_DIR / "codesec.status").write_text(task, encoding="utf-8")
    if subtask:
        path = STATUS_DIR / "codesec.subtasks.json"
        entries = {}
        if path.exists():
            try:
                entries = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                entries = {}
        entries[subtask] = {
            "status": status or "running",
            "task": task,
            "updated_at": datetime.now().isoformat(),
        }
        path.write_text(json.dumps(entries, indent=2), encoding="utf-8")


def slug(value):
    clean = re.sub(r"[^A-Za-z0-9_.-]+", "_", value.strip()).strip("_")
    return clean or "unknown_program"


def discover_repositories(scope_file):
    repositories = []
    search_paths = [scope_file]
    search_paths.extend((ROOT / "assets").rglob("*"))
    search_paths.extend((ROOT / "output").rglob("*"))
    search_paths.extend((ROOT / "reports").rglob("*"))
    search_paths.extend((ROOT / "programs").rglob("*"))

    for path in search_paths:
        if not isinstance(path, Path) or not path.is_file():
            continue
        try:
            relative_parts = path.relative_to(ROOT).parts
        except ValueError:
            relative_parts = ()
        if "final_" in relative_parts:
            continue
        if "codesec" in relative_parts:
            continue
        if path.suffix.lower() not in ("", ".txt", ".csv", ".json", ".jsonl", ".xml", ".log"):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        try:
            rel_parts = path.relative_to(ROOT).parts
        except ValueError:
            rel_parts = ()
        path_program = None
        if "programs" in rel_parts:
            position = rel_parts.index("programs")
            if len(rel_parts) > position + 1:
                path_program = rel_parts[position + 1]
        if not path_program and "hackerone" in path.name.lower():
            program_match = re.search(r"hackerone[^_]*_([^/.]+)", path.name,
                                      re.IGNORECASE)
            if program_match:
                path_program = program_match.group(1)

        for line in text.splitlines():
            team = TEAM_PATTERN.search(line)
            program = team.group(1) if team else path_program or "default"
            for match in REPO_PATTERN.findall(line):
                url = match.rstrip(".,)")
                repositories.append({"program": slug(program), "url": url,
                                     "source": str(path)})
    unique = {(item["program"], item["url"]): item for item in repositories}
    return list(unique.values())


def ensure_source(program, repo_url):
    program_dir = PROGRAMS_DIR / program
    source_dir = program_dir / "source"
    source_dir.mkdir(parents=True, exist_ok=True)
    marker = source_dir / "repositories.json"
    entries = []
    if marker.exists():
        try:
            entries = json.loads(marker.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            entries = []
    if repo_url not in entries:
        entries.append(repo_url)
        marker.write_text(json.dumps(entries, indent=2), encoding="utf-8")

    if repo_url:
        target = source_dir / slug(repo_url.rstrip("/").split("/")[-1].replace(".git", ""))
        if not target.exists():
            set_status(f"cloning {repo_url}", "repositories", "running")
            command = ["git", "clone", "--depth", "1", repo_url, str(target)]
            clone_path = source_dir / "clone-results.json"
            clone_path.write_text(json.dumps({
                "url": repo_url, "target": str(target),
                "command": command, "status": "running",
            }, indent=2), encoding="utf-8")
            try:
                result = run_tool(
                    command,
                    capture_output=True, text=True, timeout=600)
                clone_info = {
                    "url": repo_url, "target": str(target),
                    "command": command,
                    "status": "done" if result.returncode == 0 else "failed",
                    "returncode": result.returncode,
                    "stdout": result.stdout, "stderr": result.stderr,
                }
            except (OSError, subprocess.TimeoutExpired) as error:
                clone_info = {"url": repo_url, "target": str(target),
                              "command": command, "status": "failed",
                              "error": str(error)}
            clone_path.write_text(
                json.dumps(clone_info, indent=2), encoding="utf-8")
        return source_dir
    return source_dir


LANGUAGE_EXTENSIONS = {
    "python": {".py"},
    "javascript": {".js", ".jsx", ".mjs", ".cjs"},
    "typescript": {".ts", ".tsx"},
    "java": {".java"},
    "go": {".go"},
    "rust": {".rs"},
    "php": {".php"},
    "ruby": {".rb"},
    "c": {".c", ".h"},
    "cpp": {".cpp", ".cc", ".cxx", ".hpp"},
    "csharp": {".cs"},
    "kotlin": {".kt", ".kts"},
    "swift": {".swift"},
}


def detect_languages(source_dir):
    counts = {language: 0 for language in LANGUAGE_EXTENSIONS}
    for path in source_dir.rglob("*"):
        if not path.is_file() or ".git" in path.parts:
            continue
        for language, suffixes in LANGUAGE_EXTENSIONS.items():
            if path.suffix.lower() in suffixes:
                counts[language] += 1
    return {language: count for language, count in counts.items() if count}


def runner_candidates(language):
    names = (
        f"{language}.py",
        f"codesec-{language}.py",
        f"{language}_security.py",
    )
    directories = (
        ENGINE_DIR / "codesec_scripts",
        ENGINE_DIR / "scripts" / "codesec",
        ROOT / "codesec_scripts",
    )
    for directory in directories:
        for name in names:
            path = directory / name
            if path.exists():
                yield path


def invoke_runner(runner, source_dir, report_dir, language, program, repo_url):
    report_dir.mkdir(parents=True, exist_ok=True)
    report_file = report_dir / f"{language}-security.json"
    env = os.environ.copy()
    env.update({
        "SOURCE_DIR": str(source_dir),
        "REPO_URL": repo_url,
        "OUTPUT_DIR": str(report_dir),
        "LANGUAGE": language,
        "PROGRAM": program,
    })
    checkpoint_path = STATUS_DIR / "codesec.checkpoint.json"
    try:
        checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        checkpoint = {}
    checkpoint_key = f"{program}|{language}"
    if RESUME and checkpoint.get(checkpoint_key, {}).get("status") == "done" and report_file.exists():
        return "done"

    command = [
        sys.executable, str(runner), str(source_dir), str(report_file),
    ]
    runner_result = report_dir / f"{language}-runner.json"
    runner_result.write_text(json.dumps({
        "language": language,
        "program": program,
        "command": command,
        "status": "running",
    }, indent=2), encoding="utf-8")
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=1800,
            env=env,
        )
        status = "done" if proc.returncode == 0 else "failed"
        result = {
            "runner": str(runner),
            "language": language,
            "program": program,
            "repository": repo_url,
            "source": str(source_dir),
            "report": str(report_file),
            "command": command,
            "exit_code": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "timestamp": datetime.now().isoformat(),
        }
        runner_result.write_text(
            json.dumps(result, indent=2), encoding="utf-8")
        checkpoint[checkpoint_key] = {
            "status": status,
            "runner": str(runner),
            "report": str(report_file),
            "updated_at": datetime.now().isoformat(),
        }
        temporary = checkpoint_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(checkpoint, indent=2), encoding="utf-8")
        temporary.replace(checkpoint_path)
        return status
    except (subprocess.TimeoutExpired, OSError) as error:
        runner_result.write_text(
            json.dumps({"language": language, "status": "failed",
                        "program": program, "command": command,
                        "error": str(error)}, indent=2),
            encoding="utf-8")
        return "failed"


def main():
    parser = argparse.ArgumentParser(description="Code security stage")
    parser.add_argument("scope", nargs="?", default=str(ROOT / "assets" / "hackerone_scope.csv"))
    parser.add_argument("--language", choices=tuple(LANGUAGE_EXTENSIONS))
    args = parser.parse_args()
    scope_file = Path(args.scope).resolve()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    PROGRAMS_DIR.mkdir(parents=True, exist_ok=True)
    set_status("discovering repositories", "repositories", "running")
    repositories = discover_repositories(scope_file)

    programs = {item["program"] for item in repositories}
    try:
        scope_text = scope_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        scope_text = ""
    for match in TEAM_PATTERN.findall(scope_text):
        programs.add(slug(match))
        (PROGRAMS_DIR / slug(match) / "source").mkdir(parents=True, exist_ok=True)
    for program_dir in PROGRAMS_DIR.iterdir():
        if program_dir.is_dir() and (program_dir / "source").exists():
            programs.add(program_dir.name)

    manifest = {
        "timestamp": datetime.now().isoformat(),
        "repositories": [
            {
                **item,
                "source_folder": str(
                    PROGRAMS_DIR / item["program"] / "source"
                ),
            }
            for item in repositories
        ],
        "programs": [
            {
                "name": program,
                "source_folder": str(PROGRAMS_DIR / program / "source"),
                "repositories": [
                    item["url"] for item in repositories
                    if item["program"] == program
                ],
            }
            for program in sorted(programs)
        ],
    }
    (OUT_DIR / "repositories.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8")
    set_status(f"{len(repositories)} repositories found",
               "repositories", "done")

    for program in sorted(programs):
        program_repos = [item for item in repositories
                         if item["program"] == program]
        repo_url = program_repos[0]["url"] if program_repos else ""
        source_dir = ensure_source(program, repo_url)
        for repo in program_repos[1:]:
            ensure_source(program, repo["url"])
        report_dir = OUT_DIR / program

        languages = detect_languages(source_dir)
        if args.language:
            languages = ({args.language: languages[args.language]}
                         if args.language in languages else {})
        if not languages:
            set_status(f"{program}: no source detected", "snippets",
                       "done")
            continue
        for language, count in languages.items():
            set_status(f"{program}: analyzing {language}",
                       language, "running")
            runners = list(runner_candidates(language))
            if not runners:
                set_status(f"{program}: no {language} runner attached",
                           language, "pending")
                continue
            status = invoke_runner(
                runners[0], source_dir, report_dir,
                language, program, repo_url)
            set_status(f"{program}: {language} {status}",
                       language, status)

    set_status("finished")
    print(f"[codesec] finished: {len(repositories)} repositories")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
