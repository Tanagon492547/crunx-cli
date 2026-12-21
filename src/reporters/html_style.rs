/// Self-contained inline CSS for 100% offline CRUX HTML reports (zero external CDNs or fonts).
pub const REPORT_CSS: &str = r#"
:root {
  --bg: #f6f8fa;
  --surface: #ffffff;
  --surface-alt: #f0f3f6;
  --border: #d0d7de;
  --text: #1f2328;
  --muted: #59636e;
  --accent: #0969da;
  --p0: #cf222e;
  --p1: #bc4c00;
  --p2: #9a6700;
  --p3: #0969da;
  --ok: #1a7f37;
  --warn-bg: #fff8c5;
  --warn-fg: #7d4e00;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0d1117;
    --surface: #161b22;
    --surface-alt: #1f2630;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #58a6ff;
    --p0: #f85149;
    --p1: #f0883e;
    --p2: #d29922;
    --p3: #58a6ff;
    --ok: #3fb950;
    --warn-bg: #3b2f00;
    --warn-fg: #f2cc60;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px 16px 48px;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}
.container { max-width: 1080px; margin: 0 auto; }
header, .card, .finding-card, .test-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 18px 20px;
  margin-bottom: 16px;
}
h1 { margin: 0 0 8px; font-size: 1.5rem; }
h2 { margin: 24px 0 12px; font-size: 1.2rem; }
.meta {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 18px;
  font-size: 0.88rem;
  color: var(--muted);
}
.meta code, .loc code, .rule code {
  color: var(--text);
  background: var(--surface-alt);
  padding: 1px 6px;
  border-radius: 5px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.85em;
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 12px;
  margin-bottom: 16px;
}
.kpi {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px;
  text-align: center;
}
.kpi .num { font-size: 1.7rem; font-weight: 700; display: block; }
.kpi .label { font-size: 0.82rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
.kpi.p0 .num { color: var(--p0); }
.kpi.p1 .num { color: var(--p1); }
.kpi.p2 .num { color: var(--p2); }
.kpi.p3 .num { color: var(--p3); }
.ledger {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 10px;
  margin-top: 8px;
}
.ledger-item {
  background: var(--surface-alt);
  border-radius: 8px;
  padding: 10px 12px;
}
.ledger-item .k { font-size: 0.78rem; color: var(--muted); display: block; }
.ledger-item .v { font-size: 1.1rem; font-weight: 600; font-variant-numeric: tabular-nums; }
.toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 12px;
}
.filter-btn {
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text);
  padding: 5px 12px;
  border-radius: 999px;
  font-size: 0.85rem;
  cursor: pointer;
}
.filter-btn.active {
  background: var(--accent);
  border-color: var(--accent);
  color: #ffffff;
}
.visible-count { margin-left: auto; font-size: 0.85rem; color: var(--muted); }
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 700;
  letter-spacing: 0.02em;
  margin-right: 6px;
}
.sev-P0 { background: var(--p0); color: #fff; }
.sev-P1 { background: var(--p1); color: #fff; }
.sev-P2 { background: var(--p2); color: #fff; }
.sev-P3 { background: var(--p3); color: #fff; }
.badge-verified { background: var(--ok); color: #fff; }
.badge-unverified { background: var(--warn-bg); color: var(--warn-fg); border: 1px solid var(--warn-fg); }
.finding-head { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-bottom: 8px; }
.finding-title { font-weight: 600; font-size: 1.02rem; }
.finding-sub { font-size: 0.83rem; color: var(--muted); margin-bottom: 8px; }
pre {
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px;
  overflow-x: auto;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.84rem;
  margin: 10px 0 0;
}
.empty { color: var(--muted); font-style: italic; }
.hidden { display: none !important; }
footer { text-align: center; color: var(--muted); font-size: 0.8rem; margin-top: 28px; }
@media print {
  body { background: #fff; color: #000; padding: 0; }
  .toolbar { display: none; }
  .finding-card, .test-card, .card, header { break-inside: avoid; }
}
"#;

/// Zero-dependency client-side filter script embedded inline in the HTML report.
pub const REPORT_FILTER_JS: &str = r#"
(function () {
  var buttons = document.querySelectorAll('.filter-btn');
  var cards = document.querySelectorAll('.finding-card');
  var counter = document.getElementById('visible-count');
  function applyFilter(filter) {
    var shown = 0;
    cards.forEach(function (card) {
      var sev = card.getAttribute('data-severity');
      var ver = card.getAttribute('data-verified');
      var match = filter === 'all' ||
        (filter === 'unverified' && ver === 'false') ||
        sev === filter;
      card.classList.toggle('hidden', !match);
      if (match) shown += 1;
    });
    if (counter) counter.textContent = shown + ' / ' + cards.length + ' shown';
  }
  buttons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      buttons.forEach(function (b) { b.classList.remove('active'); });
      btn.classList.add('active');
      applyFilter(btn.getAttribute('data-filter'));
    });
  });
  applyFilter('all');
})();
"#;
