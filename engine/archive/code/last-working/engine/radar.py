import time
from pathlib import Path

try:
    import keyboard
except ImportError:
    keyboard = None

from utils import get_csv, group_by_asset_type, batch_operation, get_code, list_bugcrowd_assets_in_program, get_all_open_programs_bugcrowd, create_chrome_driver
from selenium.webdriver.chrome.options import Options
import csv
import os

DISCOVERY_STATUS = Path("output/.status/discovery.status")


def write_discovery_status(status, task):
    DISCOVERY_STATUS.parent.mkdir(parents=True, exist_ok=True)
    temporary = DISCOVERY_STATUS.with_suffix(".tmp")
    temporary.write_text(f"{status}: {task}", encoding="utf-8")
    temporary.replace(DISCOVERY_STATUS)


sites = []

with open("bbp-sites.txt", "r", encoding="utf-8") as file:
    sites = [line.strip() for line in file if line.strip()]

if not os.path.exists("./programs/last_sync_hackerone.txt"):
    with open("./programs/last_sync_hackerone.txt", "w") as f:
        f.write("")

if not os.path.exists("./scope/hackerone_assets.txt"):
    with open("./scope/hackerone_assets.txt", "w") as f:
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
                browser.get(url)
                print("Waiting for page to load...")
                #scroll_result = browser.execute_script(get_code("scroll"))
                last, stable = 0, 0
                for _ in range(120):
                    time.sleep(0.5)
                    count = browser.execute_script(get_code("scroll"))
                    stable = stable + 1 if count == last else 0
                    last = count
                    if stable >= 4:
                        break
                time.sleep(8)
                programs = []

                if "hackerone.com" == site.split("/")[0]:
                    programs = browser.execute_script(
                        get_code("list_programs"),
                        classnames_for_each_bbp_site["hackerone"],
                    )
                    bbp_programs["hackerone"].extend(programs)
                    # must create an independent process to handle the asset gathering while the main process continues to discover programs
                    # it will render each site and head /assets/download_csv.csv, then it will create one csv data for each program and store everything in the following variable called hackerone_assets_by_program
                    hackerone_assets_by_program = {}
                    
                    print("Listing assets for "+ str(len(programs)) + " programs...")
                    csv_urls = []
                    for p in programs:
                        bbp_url = p[:21]+"/teams"+p[21:-10]+"/assets/download_csv.csv"
                        csv_urls.append(bbp_url)
                        #result_csv = get_csv(bbp_url)
                        #time.sleep(1)
                        #hackerone_assets_by_program[p[21:-10]] = result_csv
                    with open("./programs/last_sync_hackerone.txt", "r") as f:
                        last_sync_programs = [line.strip() for line in f if line.strip()]
                    if len(last_sync_programs) < len(programs) or len(last_sync_programs) == 0 or last_sync_programs[0] != programs[0]:
                        print("New programs detected; updating last_sync_hackerone.txt...")
                        print(programs)
                        with open("./programs/last_sync_hackerone.txt", "w") as f:
                            f.write("\n".join(programs) + "\n")
                        result_csv = batch_operation(threads=10, func=get_csv, params=csv_urls)
                        # at this point we already have the scopes for hackerone open programs, ordered by the newest ones
                        global_assets["hackerone"] = result_csv
                        print(result_csv)
                        with open("./scope/hackerone_assets.txt", "w") as f:
                            writer = csv.writer(f)
                            writer.writerows(result_csv) 
                            #f.write("\n".join(global_assets["hackerone"]) + "\n")
                    else:
                        print("skipping hackerone scope update: no new programs detected; ")
                        with open("./scope/hackerone_assets.txt", "r") as f:
                            reader = csv.reader(f)
                            result_csv = list(reader)
                            global_assets["hackerone"] = result_csv
                
                elif "bugcrowd.com" == site.split("/")[0]:
                    programs = get_all_open_programs_bugcrowd()
                    bbp_programs["bugcrowd"].extend(programs)
                    print("Listing assets for each program...")
                    # must create an independent process to handle the asset gathering while the main process continues to discover programs
                    # it will render each site and run console.log(1), with the response then it will create one csv data for each program and store everything in the following variable called bugcrowd_assets_by_program
                    bugcrowd_assets_by_program = {}

                    # for p in programs:
                    #     bugcrowd_assets_by_program[p[33:]] = result_csv
                    # input(programs)
                    result_csv = batch_operation(threads=10, func=list_bugcrowd_assets_in_program, params=programs)
                    # input("RESULT: ", result_csv)

                    # at this point we already have the scopes for bugcrowd open programs, ordered by the newest ones
                    global_assets["bugcrowd"] = bugcrowd_assets_by_program

                
                else:
                    print("Unsupported platform; skipping program extraction.")
                    continue
        print("\n------------------\n")
        print("READY FOR RECONNAISSANCE.")
        print("DISCOVERY PHASE FINISHED SYNCING SCOPES! \nAwaiting 100seconds before next discovery phase...")
        write_discovery_status("idle", "waiting 100 seconds before next cycle")
        time.sleep(100)
        os.system("cls" if os.name == "nt" else "clear")
        # print("Grouping assets by type...")
        # assets_by_type["hackerone"] = group_by_asset_type(global_assets["hackerone"])
        # assets_by_type["bugcrowd"] = group_by_asset_type(global_assets["bugcrowd"])
        # print(assets_by_type["hackerone"].keys())

        
