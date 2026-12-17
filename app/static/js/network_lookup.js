'use strict';

/* Network Lookup — which firewall owns / routes to / covers a network.
   Relies on globals from hygiene.js: esc(), download(), debounce(). */

let nwRows     = [];
let nwFiltered = [];
let nwReport   = null;
let nwPage     = 1;
let nwPageSize = 25;
let nwFilter   = '';
let nwAdomName = '';
let nwLast     = null;   // { adom, query } of the last successful search

const $nw = id => document.getElementById(id);

const NW_KIND = {
  attached:      { label: 'Directly attached (owner)',  color: '#065f46', bg: '#d1fae5' },
  routed:        { label: 'Has route (transit/remote)', color: '#1e40af', bg: '#dbeafe' },
  broader:       { label: 'Broader route only',         color: '#92400e', bg: '#fef3c7' },
  more_specific: { label: 'More specific inside',       color: '#374151', bg: '#e5e7eb' },
};

function _nwBadge(kind) {
  const k = NW_KIND[kind] || { label: kind, color: '#374151', bg: '#e5e7eb' };
  return `<span style="background:${k.bg};color:${k.color};padding:2px 8px;border-radius:4px;font-size:.78rem;font-weight:600;white-space:nowrap">${esc(k.label)}</span>`;
}

function _nwUpdateSearchBtn() {
  $nw('nwSearchBtn').disabled = !$nw('nwAdom').value || !$nw('nwQuery').value.trim();
}

function _nwLabel(kind) {
  return (NW_KIND[kind] || {}).label || kind;
}

function applyNwFilter() {
  if (!nwFilter) { nwFiltered = nwRows; return; }
  const q = nwFilter.toLowerCase();
  nwFiltered = nwRows.filter(r =>
    [r.device, r.vdom, _nwLabel(r.kind), r.prefix, r.source, r.interface, r.gateway, r.status, r.note]
      .some(v => String(v ?? '').toLowerCase().includes(q))
  );
}

function _nwAgo(iso) {
  const t = Date.parse(iso || '');
  if (Number.isNaN(t)) return '';
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  if (s < 90)    return 'just now';
  if (s < 5400)  return `${Math.round(s / 60)} min ago`;
  if (s < 129600) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}

function _nwSourceText(rep) {
  if (rep.source === 'live') return 'Live — every firewall was queried just now.';
  const ago = _nwAgo(rep.data_as_of);
  return ago
    ? `Cached data — oldest value collected ${ago} (${new Date(rep.data_as_of).toLocaleString()}).`
    : 'Cached data — no stored data was available for the firewalls in this ADOM.';
}

function _nwRenderSource(rep) {
  $nw('nwSource').textContent = _nwSourceText(rep);
  $nw('nwLiveBtn').style.display = rep.source === 'cache' ? '' : 'none';
  $nw('nwLiveBtn').disabled = false;
}

function _nwCapsText(rep) {
  const c = rep.more_specific_counts || {};
  const bits = [];
  if (c.hidden) bits.push(`${c.hidden} more-specific entr${c.hidden === 1 ? 'y' : 'ies'} not shown (limit: 5 per firewall, 200 total) — narrow your search to see them.`);
  if (c.excluded_host_routes) bits.push(`${c.excluded_host_routes} /32 host or loopback entr${c.excluded_host_routes === 1 ? 'y' : 'ies'} inside the network not listed.`);
  if (rep.default_route_only_count) bits.push(`${rep.default_route_only_count} firewall${rep.default_route_only_count === 1 ? ' has' : 's have'} only a default route toward this network.`);
  return bits;
}

function renderNwTable() {
  const rows  = nwFiltered;
  const total = Math.ceil(rows.length / nwPageSize) || 1;
  nwPage      = Math.min(nwPage, total);
  const slice = rows.slice((nwPage - 1) * nwPageSize, nwPage * nwPageSize);

  const shown = rows.length === nwRows.length
    ? `${nwRows.length} result${nwRows.length !== 1 ? 's' : ''}`
    : `${rows.length} of ${nwRows.length} result${nwRows.length !== 1 ? 's' : ''}`;
  $nw('nwCount').textContent = `${shown} — page ${nwPage} of ${total}`;

  const statusCell = s => {
    const cls = s === 'down' ? 'var(--status-red)' : s === 'up' ? 'var(--status-green)' : 'var(--text-muted)';
    return `<span style="color:${cls};font-weight:600">${esc(s || '—')}</span>`;
  };

  $nw('nwTbody').innerHTML = slice.map((r, i) => {
    const via = [r.source, r.interface].filter(Boolean).join(' · ');
    return `<tr>
      <td style="font-size:.8rem;color:var(--text-muted)">${(nwPage - 1) * nwPageSize + i + 1}</td>
      <td><strong>${esc(r.device)}</strong>${r.note ? `<div style="font-size:.72rem;color:var(--text-muted)">${esc(r.note)}</div>` : ''}</td>
      <td style="font-size:.8rem;color:var(--text-muted)">${esc(r.vdom)}</td>
      <td>${_nwBadge(r.kind)}</td>
      <td style="font-size:.85rem">${esc(r.prefix)}</td>
      <td style="font-size:.8rem">${esc(via)}</td>
      <td style="font-size:.8rem">${esc(r.gateway)}</td>
      <td style="font-size:.8rem">${esc(r.distance)}</td>
      <td>${statusCell(r.status)}</td>
    </tr>`;
  }).join('') || `<tr><td colspan="9" class="empty-state" style="padding:.85rem 1rem">${nwFilter ? 'No results match your filter.' : ((nwReport && ((nwReport.unknown_devices || []).length || (nwReport.partial_devices || []).length)) ? 'No matches among the firewalls that were fully checked — see the list above for those that were not.' : 'No firewall has this network on an interface, a route to it, or entries inside it.')}</td></tr>`;

  const pg = $nw('nwPagination');
  if (total <= 1) { pg.innerHTML = ''; return; }
  const btn = (label, page, disabled, active) =>
    `<button class="pg-btn${active ? ' active' : ''}" data-nwpage="${page}" ${disabled ? 'disabled' : ''}>${label}</button>`;
  let html = btn('&laquo;&laquo;', 1, nwPage === 1, false) + btn('&lsaquo;', nwPage - 1, nwPage === 1, false);
  const s = Math.max(1, nwPage - 2), e = Math.min(total, s + 4);
  for (let i = s; i <= e; i++) html += btn(i, i, false, i === nwPage);
  html += btn('&rsaquo;', nwPage + 1, nwPage === total, false) + btn('&raquo;&raquo;', total, nwPage === total, false);
  pg.innerHTML = html;
}

function _nwRenderReport(rep) {
  nwReport = rep;
  nwRows   = rep.results || [];
  nwPage   = 1;
  nwFilter = '';
  $nw('nwFilter').value = '';

  $nw('nwSummary').textContent = rep.summary || '';
  _nwRenderSource(rep);

  const warn = $nw('nwWarnings');
  warn.textContent = (rep.warnings || []).join(' ');
  warn.style.display = (rep.warnings || []).length ? '' : 'none';

  const unk = [
    ...(rep.unknown_devices || []).map(u => `${u.device} (${u.reason})`),
    ...(rep.partial_devices || []).map(p => `${p.device} — partial: ${p.error}`),
  ];
  const unkEl = $nw('nwUnknown');
  if (unk.length) {
    unkEl.textContent = `Not fully checked — do not treat as "no match": ${unk.join('; ')}`;
    unkEl.style.display = '';
  } else {
    unkEl.style.display = 'none';
  }

  const caps = _nwCapsText(rep);
  $nw('nwCaps').textContent = caps.join(' ');
  $nw('nwCaps').style.display = caps.length ? '' : 'none';

  applyNwFilter();
  renderNwTable();
  $nw('nwResults').style.display = '';
}

async function runNetworkLookup(live = false) {
  const adom  = live ? nwLast.adom  : $nw('nwAdom').value;
  const query = live ? nwLast.query : $nw('nwQuery').value.trim();
  if (!adom || !query) return;

  $nw('nwError').style.display        = 'none';
  $nw('nwResults').style.display      = 'none';
  $nw('nwSearchBtn').disabled         = true;
  $nw('nwLiveBtn').disabled           = true;
  $nw('nwRunning').style.display      = '';
  $nw('nwProgressWrap').style.display = 'block';

  try {
    const resp = await fetch(`/api/hygiene/adoms/${encodeURIComponent(adom)}/network/lookup`, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify(live ? { network: query, live: true } : { network: query }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      $nw('nwError').textContent = data.error || 'Lookup failed.';
      $nw('nwError').style.display = '';
      return;
    }
    nwAdomName = adom;
    nwLast     = { adom, query };
    _nwRenderReport(data);
  } catch (err) {
    $nw('nwError').textContent = err.message;
    $nw('nwError').style.display = '';
  } finally {
    $nw('nwRunning').style.display      = 'none';
    $nw('nwProgressWrap').style.display = 'none';
    _nwUpdateSearchBtn();
    $nw('nwLiveBtn').disabled = false;
  }
}

/* ── Exports ────────────────────────────────────────────────────────────────── */

function _nwHeaderLines() {
  const rep = nwReport || {};
  const lines = [
    `ADOM: ${nwAdomName}`,
    `Network: ${rep.query || ''}`,
    `Generated: ${new Date().toLocaleString()}`,
    `Summary: ${rep.summary || ''}`,
    `Data: ${_nwSourceText(rep)}`,
    `Total: ${nwRows.length}  Shown: ${nwFiltered.length}`,
  ];
  (rep.warnings || []).forEach(w => lines.push(`Warning: ${w}`));
  (rep.unknown_devices || []).forEach(u => lines.push(`Unknown: ${u.device} (${u.reason})`));
  (rep.partial_devices || []).forEach(p => lines.push(`Partial: ${p.device} (${p.error})`));
  _nwCapsText(rep).forEach(c => lines.push(`Note: ${c}`));
  return lines;
}

function nwExportCsv() {
  const q = s => `"${String(s ?? '').replace(/"/g, '""')}"`;
  const header = ['#', 'Device', 'VDOM', 'Result', 'Prefix', 'Source', 'Interface', 'Gateway', 'Distance', 'Status', 'Note'];
  const lines = [..._nwHeaderLines().map(l => `# ${l}`), header.join(',')];
  nwFiltered.forEach((r, i) => {
    lines.push([i + 1, q(r.device), q(r.vdom), q(_nwLabel(r.kind)), q(r.prefix), q(r.source),
      q(r.interface), q(r.gateway), q(r.distance), q(r.status), q(r.note)].join(','));
  });
  download('network_lookup.csv', lines.join('\r\n'), 'text/csv');
}

function nwExportJson() {
  const rep = nwReport || {};
  download('network_lookup.json', JSON.stringify({
    adom: nwAdomName,
    network: rep.query,
    generated: new Date().toISOString(),
    summary: rep.summary,
    source: rep.source,
    data_as_of: rep.data_as_of,
    warnings: rep.warnings,
    unknown_devices: rep.unknown_devices,
    partial_devices: rep.partial_devices,
    more_specific_counts: rep.more_specific_counts,
    default_route_only_count: rep.default_route_only_count,
    total: nwRows.length,
    filtered: nwFiltered.length,
    results: nwFiltered,
  }, null, 2), 'application/json');
}

function nwExportPdf() {
  const rep = nwReport || {};
  const title = `Network Lookup — ${rep.query || ''} in ${nwAdomName}`;
  const rowsHtml = nwFiltered.map((r, i) => `<tr>
    <td>${i + 1}</td><td><strong>${esc(r.device)}</strong></td><td>${esc(r.vdom)}</td>
    <td>${esc(_nwLabel(r.kind))}</td><td>${esc(r.prefix)}</td>
    <td>${esc([r.source, r.interface].filter(Boolean).join(' · '))}</td>
    <td>${esc(r.gateway)}</td><td>${esc(r.distance)}</td><td>${esc(r.status)}</td>
  </tr>`).join('');
  const meta = _nwHeaderLines().map(l => `<div>${esc(l)}</div>`).join('');
  const html = `<!DOCTYPE html><html><head><meta charset="UTF-8"><title>${esc(title)}</title>
<style>
  body{font-family:sans-serif;font-size:11px;color:#1a2133;margin:1.5cm}
  h1{font-size:15px;margin-bottom:4px}
  .meta{font-size:10px;color:#5a6478;margin-bottom:12px;border-left:3px solid #93c5fd;padding-left:6px}
  table{width:100%;border-collapse:collapse}
  th{background:#eef1f5;text-align:left;padding:5px 8px;font-size:10px;text-transform:uppercase;border-bottom:2px solid #d0d7e2}
  td{padding:4px 8px;border-bottom:1px solid #e5e7eb;vertical-align:top}
  @media print{body{margin:1cm}}
</style></head><body>
<h1>${esc(title)}</h1>
<div class="meta">${meta}</div>
<table><thead><tr><th>#</th><th>Device</th><th>VDOM</th><th>Result</th><th>Prefix</th><th>Via</th><th>Gateway</th><th>Dist</th><th>Status</th></tr></thead>
<tbody>${rowsHtml}</tbody></table></body></html>`;
  const win = window.open('', '_blank');
  if (win) { win.document.write(html); win.document.close(); win.focus(); win.print(); }
}

/* ── Wiring ─────────────────────────────────────────────────────────────────── */

function _nwReset() {
  nwRows = []; nwFiltered = []; nwReport = null; nwLast = null;
  $nw('nwResults').style.display = 'none';
  $nw('nwError').style.display   = 'none';
  $nw('nwFilter').value = '';
}

$nw('nwAdom').addEventListener('change', function () {
  $nw('nwQuery').disabled = !this.value;
  if (!this.value) _nwReset();
  _nwUpdateSearchBtn();
});
$nw('nwQuery').addEventListener('input', _nwUpdateSearchBtn);
$nw('nwQuery').addEventListener('keydown', e => { if (e.key === 'Enter' && !$nw('nwSearchBtn').disabled) runNetworkLookup(false); });
$nw('nwSearchBtn').addEventListener('click', () => runNetworkLookup(false));
$nw('nwLiveBtn').addEventListener('click', () => { if (nwLast) runNetworkLookup(true); });
$nw('nwCloseBtn').addEventListener('click', () => {
  _nwReset();
  $nw('nwAdom').value = '';
  $nw('nwQuery').value = '';
  $nw('nwQuery').disabled = true;
  _nwUpdateSearchBtn();
});
$nw('nwFilter').addEventListener('input', debounce(function () {
  nwFilter = this.value; nwPage = 1; applyNwFilter(); renderNwTable();
}, 200));
$nw('nwPageSize').addEventListener('change', function () {
  nwPageSize = parseInt(this.value, 10); nwPage = 1; renderNwTable();
});
$nw('nwPagination').addEventListener('click', e => {
  const b = e.target.closest('[data-nwpage]');
  if (!b || b.disabled) return;
  nwPage = parseInt(b.dataset.nwpage, 10);
  renderNwTable();
});
$nw('nwExportCsv').addEventListener('click', nwExportCsv);
$nw('nwExportJson').addEventListener('click', nwExportJson);
$nw('nwExportPdf').addEventListener('click', nwExportPdf);
