import sys
import time
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlparse, urlsplit

ROOT = Path(__file__).resolve().parent

try:
    import keyboard
except ImportError:
    keyboard = None

from utils import get_csv, group_by_asset_type, batch_operation, get_code, list_bugcrowd_assets_in_program, get_all_open_programs_bugcrowd, create_chrome_driver
from selenium.webdriver.chrome.options import Options
import csv
import os
from selenium.common.exceptions import WebDriverException

DISCOVERY_STATUS = ROOT / "output" / ".status" / "discovery.status"
PROGRAMS_DIR = ROOT / "programs"
ASSETS_DIR = ROOT / "assets"
PROGRAM_FILES = {
    "hackerone": PROGRAMS_DIR / "hackerone.json",
    "bugcrowd": PROGRAMS_DIR / "bugcrowd.json",
}
ASSET_INVENTORIES = {
    "hackerone": ASSETS_DIR / "hackerone_assets.json",
    "bugcrowd": ASSETS_DIR / "bugcrowd_assets.json",
}


def _hackerone_asset_csv_url(program_url):
    parts = [part for part in urlsplit(program_url).path.split("/") if part]
    if "teams" in parts:
        index = parts.index("teams")
        slug = parts[index + 1] if index + 1 < len(parts) else ""
    else:
        slug = parts[-1] if parts else ""
    if not slug:
        raise ValueError(f"Cannot derive HackerOne team slug from {program_url!r}")
    return (
        "https://hackerone.com/teams/"
        f"{quote(slug, safe='')}/assets/download_csv.csv"
    )


def _bugcrowd_program_url(program):
    values = program if isinstance(program, dict) else {}
    candidates = (
        values.get("briefUrl"),
        values.get("url"),
        values.get("program_url"),
    )
    for candidate in candidates:
        if not isinstance(candidate, str) or not candidate.strip():
            continue
        candidate = candidate.strip()
        if candidate.startswith(("http://", "https://")):
            return candidate
        if candidate.startswith("/"):
            return f"https://bugcrowd.com{candidate}"
    if isinstance(program, str) and program.startswith(("http://", "https://")):
        return program
    raise ValueError(f"Bugcrowd program has no usable URL: {program!r}")


def _save_programs(platform, programs):
    entries = []
    for item in programs:
        slug, program_url = _program_details(platform, item)
        entries.append({
            "slug": slug,
            "name": (item.get("name") if isinstance(item, dict) else slug) or slug,
            "url": program_url,
            "source": item,
        })
    path = PROGRAM_FILES[platform]
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps({
        "schema": "bountyflow.bbp-programs.v1",
        "platform": platform,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "programs": entries,
    }, indent=2, ensure_ascii=False), encoding="utf-8")
    temporary.replace(path)


def _site_asset_inventory(platform):
    path = ASSET_INVENTORIES[platform]
    if not path.exists():
        return {
            "schema": "bountyflow.bbp-site-assets.v1",
            "site": platform,
            "updated_at": None,
            "programs": {},
        }
    inventory = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(inventory, dict)
            or inventory.get("schema") != "bountyflow.bbp-site-assets.v1"
            or inventory.get("site") != platform
            or not isinstance(inventory.get("programs"), dict)):
        raise ValueError(f"Invalid BBP asset inventory: {path}")
    return inventory


def _save_site_assets(platform, program_records):
    path = ASSET_INVENTORIES[platform]
    inventory = {
        "schema": "bountyflow.bbp-site-assets.v1",
        "site": platform,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "programs": {
            record["slug"]: record for record in program_records
        },
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(inventory, indent=2, ensure_ascii=False),
                         encoding="utf-8")
    temporary.replace(path)


def _program_details(platform, program, source_url=""):
    values = program if isinstance(program, dict) else {}
    program_url = (
        program if isinstance(program, str)
        and program.startswith(("http://", "https://")) else ""
    )
    if not program_url:
        for key in ("url", "briefUrl", "engagementUrl", "program_url"):
            value = values.get(key)
            if isinstance(value, str) and value.startswith(("http://", "https://")):
                program_url = value
                break
            if platform == "bugcrowd" and isinstance(value, str) and value.startswith("/"):
                program_url = f"https://bugcrowd.com{value}"
                break
    if not program_url:
        program_url = source_url

    slug = ""
    for key in ("slug", "code", "name"):
        value = values.get(key)
        if isinstance(value, str) and value.strip():
            slug = value.strip()
            break
    if not slug:
        identity_url = source_url or program_url
        path_parts = [part for part in urlparse(identity_url).path.split("/") if part]
        for marker in ("teams", "engagements", "programs"):
            if marker in path_parts:
                index = path_parts.index(marker)
                if index + 1 < len(path_parts):
                    slug = path_parts[index + 1]
                    break
        if not slug and path_parts:
            slug = path_parts[-1]
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", slug).strip("_.-") or "unknown_program"
    return slug, program_url


def _asset_records(rows):
    if isinstance(rows, dict):
        rows = [rows]
    if not isinstance(rows, list):
        return [], []

    normalized = []
    for row in rows:
        if isinstance(row, (list, tuple)):
            normalized.append([str(value).strip() for value in row])
        elif isinstance(row, dict):
            normalized.append(row)
        else:
            normalized.append([str(row).strip()])

    headers = []
    data_rows = normalized
    if normalized and isinstance(normalized[0], list):
        candidate = [str(value).strip() for value in normalized[0]]
        known = {
            "identifier", "asset_identifier", "asset identifier", "asset",
            "asset_type", "asset type", "scope", "eligible_for_submission",
        }
        if any(re.sub(r"\s+", " ", name.lower()) in known for name in candidate):
            headers = candidate
            data_rows = normalized[1:]

    assets = []
    for row in data_rows:
        if isinstance(row, dict):
            fields = {str(key).strip(): value for key, value in row.items()}
        elif headers:
            fields = {
                header: row[index] if index < len(row) else ""
                for index, header in enumerate(headers)
            }
        else:
            fields = {f"column_{index + 1}": value
                      for index, value in enumerate(row)}

        lowered = {
            re.sub(r"[^a-z0-9]+", "_", key.lower()).strip("_"): value
            for key, value in fields.items()
        }
        identifier = next(
            (lowered[key] for key in (
                "identifier", "asset_identifier", "asset", "target", "domain", "url"
            )
             if lowered.get(key) not in (None, "")),
            next(iter(fields.values()), ""),
        )
        asset_type = next(
            (value for key, value in lowered.items()
             if key in ("asset_type", "type")),
            row[1] if not headers and isinstance(row, list) and len(row) > 1 else "",
        )
        in_scope = next(
            (value for key, value in lowered.items()
             if key in ("in_scope", "scope_status", "scope")),
            None,
        )
        assets.append({
            "identifier": identifier,
            "asset_type": asset_type,
            "in_scope": in_scope,
            "fields": fields,
            "source_row": row,
        })
    return headers, assets


def _program_asset_record(platform, program, rows, source_url="", error=None):
    slug, program_url = _program_details(platform, program, source_url)
    headers, assets = _asset_records(rows)
    in_scope_values = {"true", "yes", "1", "in scope", "in-scope", "eligible"}
    out_of_scope_values = {"false", "no", "0", "out of scope", "out-of-scope"}
    for asset in assets:
        value = asset["in_scope"]
        if value is None:
            asset["in_scope"] = True
        elif isinstance(value, str):
            normalized = value.strip().lower()
            if normalized in out_of_scope_values:
                asset["in_scope"] = False
            elif normalized in in_scope_values:
                asset["in_scope"] = True
            else:
                asset["in_scope"] = True
        else:
            asset["in_scope"] = bool(value)
    assets = [asset for asset in assets if asset["in_scope"]]
    record = {
        "slug": slug,
        "name": (program.get("name") if isinstance(program, dict) else slug) or slug,
        "url": program_url,
        "asset_source": source_url,
        "asset_count": len(assets),
        "headers": headers,
        "assets": assets,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "status": "failed" if error else "done",
    }
    if error:
        record["error"] = str(error)
    return record


def _keep_last_good_assets(record, cached_programs):
    if record.get("status") != "failed":
        return record
    previous = cached_programs.get(record["slug"])
    if not isinstance(previous, dict) or previous.get("status") not in ("done", "stale"):
        return record
    retained = dict(previous)
    retained.update({
        "status": "stale",
        "last_fetch_error": record.get("error", "asset fetch failed"),
        "updated_at": record.get("updated_at"),
    })
    return retained


def _write_hackerone_scope(program_records):
    path = ASSETS_DIR / "hackerone_scope.csv"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(["# identifier", "asset_type", "in_scope", "program", "fields"])
        for program in program_records:
            for asset in program["assets"]:
                writer.writerow([
                    asset["identifier"], asset["asset_type"], asset["in_scope"],
                    program["slug"],
                    json.dumps(asset["fields"], ensure_ascii=False),
                ])
    temporary.replace(path)


def _cached_program_records(platform):
    inventory = _site_asset_inventory(platform)
    programs = inventory.get("programs", {})
    return list(programs.values()) if isinstance(programs, dict) else []


def _scroll_hackerone_listing(browser):
    class_name = classnames_for_each_bbp_site["hackerone"]
    previous = None
    stable = 0
    for _ in range(600):
        metrics = browser.execute_script(get_code("scroll"), class_name)
        if (not isinstance(metrics, dict)
                or not isinstance(metrics.get("height"), int)
                or not isinstance(metrics.get("count"), int)):
            raise RuntimeError("HackerOne scroll returned invalid page metrics")
        if metrics == previous:
            stable += 1
        else:
            stable = 0
            write_discovery_status(
                "running",
                f"loading HackerOne programs ({metrics['count']} loaded)",
            )
        previous = metrics
        if stable >= 5:
            time.sleep(1)
            settled = browser.execute_script(
                get_code("scroll"), class_name, False)
            if settled == previous:
                return settled
            previous = settled
            stable = 0
        else:
            time.sleep(1)
    raise TimeoutError(
        "HackerOne program listing did not stabilize after 600 scroll attempts "
        f"(last metrics: {previous})"
    )


def write_discovery_status(status, task):
    DISCOVERY_STATUS.parent.mkdir(parents=True, exist_ok=True)
    temporary = DISCOVERY_STATUS.with_suffix(".tmp")
    temporary.write_text(f"{status}: {task}", encoding="utf-8")
    temporary.replace(DISCOVERY_STATUS)


sites = []

with (ROOT / "bbp-sites.txt").open(encoding="utf-8") as file:
    sites = [line.strip() for line in file if line.strip()]

PROGRAMS_DIR.mkdir(parents=True, exist_ok=True)
ASSETS_DIR.mkdir(parents=True, exist_ok=True)
last_sync_file = PROGRAMS_DIR / "last_sync_hackerone.txt"
last_sync_bugcrowd_file = PROGRAMS_DIR / "last_sync_bugcrowd.txt"
scope_export_file = ASSETS_DIR / "hackerone_scope.csv"
last_sync_file.parent.mkdir(parents=True, exist_ok=True)
scope_export_file.parent.mkdir(parents=True, exist_ok=True)
for sync_path in (last_sync_file, last_sync_bugcrowd_file):
    if not sync_path.exists():
        sync_path.write_text("", encoding="utf-8")

if not scope_export_file.exists():
    with scope_export_file.open("w", encoding="utf-8") as f:
        f.write("")

    

options = Options()
options.add_argument("--headless=new")
options.add_argument("--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) ")

classnames_for_each_bbp_site = {
    "hackerone": "Button-module_u1-button__OJmLM Button-module_u1-button--fill__dIsoD Button-module_u1-button--secondary__T13hl Button-module_u1-button--rounded-all__h9prY",
    "bugcrowd": "bc-program-card__logo-backdrop",
}



bbp_programs = {
    "hackerone": [],
    "bugcrowd": [],
}

global_assets = {
}

assets_by_type = {
}

paused = False

def on_stop():
    global paused
    print("Stopped.")
    os._exit(0)

if keyboard is not None:
    try:
        keyboard.add_hotkey('ctrl+s', on_stop)
    except (ImportError, OSError) as error:
        print(f"keyboard hotkey unavailable ({error}); stop discovery with the orchestrator")
else:
    print("keyboard module unavailable; stop discovery with the orchestrator")

write_discovery_status("running", "starting browser")
with create_chrome_driver(options) as browser:
    while(True):
        discovery_error = None
        write_discovery_status("running", "starting discovery cycle")
        print("DISCOVERY")
        print("syncing scopes for all bounty platforms...")
        if not paused:
            for site in sites:
                write_discovery_status("running", f"scanning {site}")
                print("\nListing programs in:  ", site)
                platform = "hackerone" if "hackerone" in site else (
                    "bugcrowd" if "bugcrowd" in site else site)
                url = site if site.startswith(("http://", "https://")) else f"https://{site}"
                programs = []

                if "hackerone.com" == site.split("/")[0]:
                    try:
                        browser.get(url)
                        listing_metrics = _scroll_hackerone_listing(browser)
                    except (RuntimeError, TimeoutError, WebDriverException) as error:
                        discovery_error = (
                            f"HackerOne listing could not be loaded: {error}"
                        )
                        print(f"[discovery] {discovery_error}", file=sys.stderr)
                        write_discovery_status("failed", discovery_error)
                        program_records = _cached_program_records("hackerone")
                        global_assets["hackerone"] = {
                            record["slug"]: record for record in program_records
                        }
                        _write_hackerone_scope(program_records)
                        continue
                    print(
                        "Loaded HackerOne listing; "
                        f"{listing_metrics['count']} program links detected."
                    )
                    programs = browser.execute_script(
                        get_code("list_programs"),
                        classnames_for_each_bbp_site["hackerone"],
                    ) or []
                    programs = list(dict.fromkeys(
                        item.strip() for item in programs
                        if isinstance(item, str) and item.strip()
                    ))
                    if not programs:
                        discovery_error = (
                            "HackerOne listing stabilized but returned no program links. "
                            "Keeping the previous program and asset inventories."
                        )
                        print(f"[discovery] {discovery_error}", file=sys.stderr)
                        write_discovery_status("failed", discovery_error)
                        program_records = _cached_program_records("hackerone")
                        global_assets["hackerone"] = {
                            record["slug"]: record for record in program_records
                        }
                        _write_hackerone_scope(program_records)
                        continue
                    bbp_programs["hackerone"].extend(programs)
                    _save_programs("hackerone", programs)
                    print(f"Listing assets for {len(programs)} programs...")
                    write_discovery_status(
                        "running",
                        f"retrieving assets for {len(programs)} HackerOne programs",
                    )
                    csv_urls = [
                        _hackerone_asset_csv_url(program) for program in programs
                    ]
                    last_sync_file.write_text(
                        "\n".join(programs) + "\n", encoding="utf-8")
                    cached_inventory = _site_asset_inventory("hackerone")
                    cached_programs = cached_inventory.get("programs", {})
                    result_csv = batch_operation(
                        threads=10, func=get_csv, params=csv_urls)
                    program_records = []
                    for index, program_url in enumerate(programs):
                        csv_url = csv_urls[index]
                        response = result_csv[index] if index < len(result_csv) else None
                        if isinstance(response, dict):
                            rows = response.get(csv_url, [])
                            error = None
                        elif isinstance(response, BaseException):
                            rows, error = [], response
                        else:
                            rows, error = [], "No asset response returned"
                        record = _program_asset_record(
                            "hackerone", program_url, rows, csv_url, error)
                        program_records.append(_keep_last_good_assets(
                            record, cached_programs))
                    _save_site_assets("hackerone", program_records)
                    global_assets["hackerone"] = {
                        record["slug"]: record for record in program_records
                    }
                    _write_hackerone_scope(program_records)
                    failed = sum(
                        1 for record in program_records
                        if record.get("status") != "done"
                    )
                    asset_count = sum(
                        record.get("asset_count", 0)
                        for record in program_records
                    )
                    write_discovery_status(
                        "running",
                        f"HackerOne assets fetched for "
                        f"{len(program_records) - failed}/{len(program_records)} "
                        f"programs ({asset_count} in-scope assets)",
                    )
                
                elif "bugcrowd.com" == site.split("/")[0]:
                    programs = get_all_open_programs_bugcrowd()
                    program_urls = [_bugcrowd_program_url(program) for program in programs]
                    unique_programs = {}
                    for program, program_url in zip(programs, program_urls):
                        unique_programs.setdefault(program_url, program)
                    program_urls = list(unique_programs)
                    programs = [unique_programs[program_url]
                                for program_url in program_urls]
                    if not programs:
                        raise RuntimeError("Bugcrowd returned no open programs")
                    bbp_programs["bugcrowd"].extend(programs)
                    _save_programs("bugcrowd", programs)
                    expected_slugs = {
                        _program_details("bugcrowd", program, program_url)[0]
                        for program, program_url in zip(programs, program_urls)
                    }
                    cached_inventory = _site_asset_inventory("bugcrowd")
                    cached_programs = cached_inventory.get("programs", {})
                    with last_sync_bugcrowd_file.open("r", encoding="utf-8") as f:
                        last_sync_programs = [line.strip() for line in f if line.strip()]
                    cache_incomplete = (
                        expected_slugs != set(cached_programs)
                        or any(cached_programs.get(slug, {}).get("status") != "done"
                               for slug in expected_slugs)
                    )
                    if (set(last_sync_programs) != set(program_urls)
                            or cache_incomplete):
                        print(
                            f"Fetching assets for all {len(programs)} Bugcrowd programs..."
                        )
                        last_sync_bugcrowd_file.write_text(
                            "\n".join(program_urls) + "\n", encoding="utf-8")
                        write_discovery_status(
                            "running",
                            f"retrieving assets for {len(programs)} Bugcrowd programs",
                        )
                        result_rows = batch_operation(
                            threads=10,
                            func=list_bugcrowd_assets_in_program,
                            params=program_urls,
                        )
                        program_records = []
                        for index, (program, program_url) in enumerate(
                            zip(programs, program_urls)
                        ):
                            response = (
                                result_rows[index]
                                if index < len(result_rows) else None
                            )
                            if isinstance(response, BaseException):
                                rows, error = [], response
                            elif response is None:
                                rows, error = [], "No asset response returned"
                            else:
                                rows, error = response, None
                            record = _program_asset_record(
                                "bugcrowd", program, rows, program_url, error)
                            program_records.append(_keep_last_good_assets(
                                record, cached_programs))
                        _save_site_assets("bugcrowd", program_records)
                        failed = sum(
                            1 for record in program_records
                            if record.get("status") != "done"
                        )
                        write_discovery_status(
                            "running",
                            f"Bugcrowd assets fetched for "
                            f"{len(program_records) - failed}/{len(program_records)} "
                            "programs",
                        )
                    else:
                        print(
                            f"Using cached assets for all {len(programs)} "
                            "Bugcrowd programs."
                        )
                        program_records = _cached_program_records("bugcrowd")
                    global_assets["bugcrowd"] = {
                        record["slug"]: record for record in program_records
                    }

                
                else:
                    print("Unsupported platform; skipping program extraction.")
                    continue
        print("\n------------------\n")
        print("READY FOR RECONNAISSANCE.")
        print("DISCOVERY PHASE FINISHED SYNCING SCOPES! \nAwaiting 100seconds before next discovery phase...")
        if discovery_error:
            write_discovery_status(
                "failed",
                f"{discovery_error}; retrying in 100 seconds",
            )
        else:
            write_discovery_status("idle", "waiting 100 seconds before next cycle")
        time.sleep(100)
        os.system("cls" if os.name == "nt" else "clear")
        # print("Grouping assets by type...")
        # assets_by_type["hackerone"] = group_by_asset_type(global_assets["hackerone"])
        # assets_by_type["bugcrowd"] = group_by_asset_type(global_assets["bugcrowd"])
        # print(assets_by_type["hackerone"].keys())

        
