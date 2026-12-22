import csv
import shutil
import tempfile
import time
from pathlib import Path
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from selenium import webdriver
import requests
import io
from concurrent.futures import ThreadPoolExecutor, as_completed
# ThreadPoolExecutor manages a pool of worker threads.
# as_completed yields futures in the order they finish (not submission order).
from typing import Callable, Any
# Type hints only, no runtime effect.
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable


def create_chrome_driver(options):
    if not options.binary_location:
        options.binary_location = next(
            (path for name in ("chromium", "chromium-browser", "google-chrome")
             if (path := shutil.which(name))),
            None,
        )
    driver_path = shutil.which("chromedriver")
    service = Service(executable_path=driver_path) if driver_path else Service()
    return webdriver.Chrome(options=options, service=service)


def get_csv(url: str, timeout: int = 30) -> list:
    resp = requests.get(url, timeout=timeout)
    resp.raise_for_status()
    return {url: list(csv.reader(io.StringIO(resp.text)))}

import requests

def get_all_open_programs_bugcrowd() -> list[dict]:
    programs = []
    page = 1
    while True:
        r = requests.get(
            "https://bugcrowd.com/engagements.json",
            params={"page": page, "sort_by": "promoted", "sort_direction": "desc"},
            headers={"User-Agent": "Mozilla/5.0"},
            timeout=30,
        ).json()
        programs.extend(r["engagements"])
        if len(programs) >= r["paginationMeta"]["totalCount"]:
            break
        page += 1
    return programs   

def list_bugcrowd_assets_in_program(bbp_url):
	options = Options()
	options.add_argument("--headless=new")
	options.add_argument("--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) ")
	# STEALTH OPTIONS TO NOT GET BLOCKED BY BUGCROWD
	# 1. Prevent Chrome from setting navigator.webdriver = true at the Blink level
	options.add_argument("--disable-blink-features=AutomationControlled")

	# 2. Remove the --enable-automation flag (kills the "controlled by automated software" infobar)
	options.add_experimental_option("excludeSwitches", ["enable-automation"])

	# 3. Disable the automation extension
	options.add_experimental_option("useAutomationExtension", False)

	# 4. Other stealth flags
	options.add_argument("--no-sandbox")
	options.add_argument("--disable-dev-shm-usage")
	options.add_argument("--window-size=1920,1080")

	# NO --headless (headed = no "HeadlessChrome" in UA)

	with create_chrome_driver(options) as browser:
		browser.execute_cdp_cmd("Page.addScriptToEvaluateOnNewDocument", {
			"source": """
				Object.defineProperty(navigator, 'webdriver', {
					get: () => undefined
				});
			"""
		})
		response = browser.get(bbp_url)
		time.sleep(3)
		print(response)
		rows = browser.execute_script(get_code("list_assets_bugcrowd"))
		print(rows)
		return rows


def group_by_asset_type(rows):
    if(type(rows) != list or len(rows) == 0):
        return None
    result = {}
    for k in set(rows[:][2]):
        result[k] = []
    for row in rows:
        input(row)
        asset_type = row[0][1]
        result[asset_type].append(row)
    return result   


def batch_operation(threads: int, func: Callable, params: list) -> list:
    #print(f"[batch] threads={threads}, func={func.__name__}, len(params)={len(params)}")
    #print(f"[batch] params[0] type={type(params[0])}, value={repr(params[0])[:60]}")

    results = [None] * len(params)

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {}
        for i, p in enumerate(params):
            if isinstance(p, dict):
                #print(f"[batch] i={i} → dict branch → func(**p)")
                futures[executor.submit(func, **p)] = i
            elif isinstance(p, (tuple, list)):
                #print(f"[batch] i={i} → tuple/list branch, len={len(p)} → func(*p)")
                futures[executor.submit(func, *p)] = i
            else:
                #print(f"[batch] i={i} → bare value branch → func(p), type={type(p)}")
                futures[executor.submit(func, p)] = i

        #print(f"[batch] submitted {len(futures)} futures, waiting for results...")

        for future in as_completed(futures):
            i = futures[future]
            try:
                res = future.result()
                #print(f"[batch] i={i} → OK, type={type(res)}, len={len(res) if res is not None else 'N/A'}")
                results[i] = res
            except Exception as e:
                #print(f"[batch] i={i} → EXCEPTION: {type(e).__name__}: {e}")
                results[i] = e

    return results   


def get_code(script):
	scripts = {
    "scroll": '''// scroll down to load all programs
(async () => {
  const MAX_TRIALS = 5;
  const WAIT_MS = 1500;
  let trials = 0;

  const scroller = (() => {
    const el = document.scrollingElement || document.documentElement;
    if (el.scrollHeight > el.clientHeight) return el;
    const candidates = [...document.querySelectorAll('*')].filter(el => {
      const style = getComputedStyle(el);
      return (style.overflowY === 'auto' || style.overflowY === 'scroll')
        && el.scrollHeight > el.clientHeight;
    });
    return candidates.sort((a, b) => b.scrollHeight - a.scrollHeight)[0] || window;
  })();

  const setScrollTop = h => { scroller === window ? window.scrollTo(0, h) : scroller.scrollTop = h; };
  const getHeight = () => scroller === window ? document.documentElement.scrollHeight : scroller.scrollHeight;

  while (trials < MAX_TRIALS) {
    const height = getHeight();
    setScrollTop(height);
    await new Promise(r => setTimeout(r, WAIT_MS));

    if (getHeight() === height) {
      trials++;
    } else {
      trials = 0;
    }
  }
})();''',

    "list_programs": '''return Array.from(
  document.getElementsByClassName(arguments[0]),
  element => element.href
).filter(Boolean);''',

    "list_assets_bugcrowd": '''//collect assets in a bugcrowd program returning matrix of (n x 2)
(()=>{
const slug = location.pathname.match(/\/engagements\/([^/]+)/)?.[1] || 'unknown';
const table = document.querySelector('table');
if (!table) return console.error('No <table> found');

const headers = [...table.querySelectorAll('thead th, tr:first-child th')].map(th => th.textContent.trim());
const rows = [...table.querySelectorAll('tbody tr')].map(tr =>
  [...tr.querySelectorAll('td')].map(td => td.textContent.trim())
);

return rows
})()
    '''
}

	return scripts[script]
