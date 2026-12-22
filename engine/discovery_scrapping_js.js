// scroll down to load all programs
(async () => {
  const MAX_TRIALS = 5;
  const WAIT_MS = 1500;
  let trials = 0;
  let lastHeight = 0;

  // Try to find the actual scroll container
  const scroller = (() => {
    const el = document.scrollingElement || document.documentElement;
    if (el.scrollHeight > el.clientHeight) return el;
    // Fallback: find the largest scrollable div
    const candidates = [...document.querySelectorAll('*')].filter(el => {
      const style = getComputedStyle(el);
      return (style.overflowY === 'auto' || style.overflowY === 'scroll')
        && el.scrollHeight > el.clientHeight;
    });
    return candidates.sort((a, b) => b.scrollHeight - a.scrollHeight)[0] || window;
  })();

  const getScrollTop = () => scroller === window ? window.scrollY : scroller.scrollTop;
  const setScrollTop = h => { scroller === window ? window.scrollTo(0, h) : scroller.scrollTop = h; };
  const getHeight = () => scroller === window ? document.documentElement.scrollHeight : scroller.scrollHeight;

  console.log(`Scrolling: ${scroller === window ? 'window' : scroller.tagName + '.' + scroller.className}`);

  while (trials < MAX_TRIALS) {
    const height = getHeight();
    setScrollTop(height);
    console.log(`Scrolled to ${height} (trials: ${trials})`);

    await new Promise(r => setTimeout(r, WAIT_MS));

    if (getHeight() === height) {
      trials++;
    } else {
      trials = 0;
    }
  }
  console.log("Reached the bottom!");
})();   
////



// HACKERONE OPEN PROGRAM DISCOVERY
////
// collect hackerone programs links
var hackerone_programs = [], hackerone_programs_aux=document.getElementsByClassName("Button-module_u1-button__OJmLM Button-module_u1-button--fill__dIsoD Button-module_u1-button--secondary__T13hl Button-module_u1-button--rounded-all__h9prY"); 
for(var i=0; i<hackerone_programs_aux.length; i++){hackerone_programs.push(hackerone_programs_aux[i].href)}
////

// collect assets in a hackerone program
(async () => {
  const FILE_NAME = 'program_scope.csv';

  const table = document.querySelector('table');
  if (!table) return console.error('No <table> found');

  const headers = [...table.querySelectorAll('thead th, tr:first-child th')]
    .map(th => th.textContent.trim());

  const rows = [...table.querySelectorAll('tbody tr')].map(tr =>
    [...tr.querySelectorAll('td')].map(td => td.textContent.trim())
  );

  // In-memory
  const data = rows.map(cells =>
    Object.fromEntries(headers.map((h, i) => [h, cells[i] ?? '']))
  );
  window.scopeData = data;
  console.log(`✓ ${data.length} rows → window.scopeData`);
  console.table(data.slice(0, 5));

  // CSV download
  const esc = v => `"${String(v).replace(/"/g, '""')}"`;
  const csv = [
    headers.map(esc).join(','),
    ...rows.map(r => r.map(esc).join(','))
  ].join('\n');

  const blob = new Blob(['\uFEFF' + csv], { type: 'text/csv;charset=utf-8;' });
  const a = Object.assign(document.createElement('a'), {
    href: URL.createObjectURL(blob),
    download: FILE_NAME
  });
  a.click();
  URL.revokeObjectURL(a.href);
  console.log(`✓ Downloaded ${FILE_NAME}`);
})();   
////

////

// BUGCROWD OPEN PROGRAM DISCOVERY
////
// collect bugcrowd programs links
var bugcrowd_programs = [], bugcrowd_programs_aux=document.getElementsByClassName("bc-program-card__logo-backdrop"); 
for(var i=0; i<bugcrowd_programs_aux.length; i++){bugcrowd_programs.push(bugcrowd_programs_aux[i].href)}
////

// collect assets in a bugcrowd program downloading csv
(()=>{
const slug = location.pathname.match(/\/engagements\/([^/]+)/)?.[1] || 'unknown';
const table = document.querySelector('table');
if (!table) return console.error('No <table> found');

const headers = [...table.querySelectorAll('thead th, tr:first-child th')].map(th => th.textContent.trim());
const rows = [...table.querySelectorAll('tbody tr')].map(tr =>
  [...tr.querySelectorAll('td')].map(td => td.textContent.trim())
);

window.scopeData = { slug, headers, rows };
console.log(`✓ ${slug}: ${rows.length} rows`);
console.table(rows);

const esc = v => `"${String(v).replace(/"/g, '""')}"`;
const csv = [headers.map(esc).join(','), ...rows.map(r => r.map(esc).join(','))].join('\n');
const blob = new Blob(['\uFEFF' + csv], { type: 'text/csv;charset=utf-8;' });
const a = Object.assign(document.createElement('a'), { href: URL.createObjectURL(blob), download: `${slug}_scope.csv` });
a.click();
URL.revokeObjectURL(a.href);
console.log(`✓ ${slug}_scope.csv`);   
})()
////

//collect assets in a bugcrowd program returning matrix of (n x 2)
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