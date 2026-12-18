const test = require('node:test');
const assert = require('node:assert');
const X = require('../../app/static/js/network_diagram_export.js');

const FOOTER = 'CONFIDENTIAL · BCSI · Handle under CIP-011.';
const SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 880 600">' +
  '<text class="nd-pill-ip">192.0.2.1/30</text><text>10.10.110.1/24</text>' +
  '<path d="M10.5,20.25 C30.1,40.2 50,60 70,80"/></svg>';
const META = {
  adom: 'Ent-1',
  firewalls: ['FW-DAL-CORE', 'FW-BRANCH-07'],
  mode: 'live',
  generated: '12/18/2026, 8:00:00 AM',
  exportedAt: '12/18/2026, 8:05:00 AM',
  exportedBy: 'demo-admin',
};

test('fileName is safe and stamped', () => {
  const d = new Date(2026, 11, 18, 8, 5);
  assert.strictEqual(X.fileName('Ent-1', d, 'html'), 'network-diagram-Ent-1-20261218-0805.html');
  assert.strictEqual(X.fileName('a/b c<d>', d), 'network-diagram-a-b-c-d-20261218-0805.html');
  assert.strictEqual(X.fileName('', d), 'network-diagram-adom-20261218-0805.html');
});

test('scrubIps hides every IPv4 and leaves coordinates alone', () => {
  assert.strictEqual(X.scrubIps('192.0.2.1/30 and 10.0.0.1'), 'x.x.x.x/30 and x.x.x.x');
  assert.strictEqual(X.scrubIps('M10.5,20.25 1.2.3'), 'M10.5,20.25 1.2.3');
});

test('HTML export carries the footer, header and drawing', () => {
  const doc = X.buildHtml({ svg: SVG, css: '.nd-pill rect{fill:#fff}', legend: '<div class="nd-legend">x</div>', footer: FOOTER, meta: META, live: true });
  assert.ok(doc.startsWith('<!DOCTYPE html>'));
  assert.strictEqual(doc.split(FOOTER).length - 1, 2, 'footer at the top and fixed at the bottom');
  assert.ok(doc.includes('ADOM Ent-1 · Live link status · Firewalls: FW-DAL-CORE, FW-BRANCH-07'));
  assert.ok(doc.includes('Exported 12/18/2026, 8:05:00 AM · by demo-admin'));
  assert.ok(doc.includes('192.0.2.1/30'), 'addresses kept when Hide IPs is off');
  assert.ok(doc.includes('<body class="nd-mode-live">'));
  assert.ok(doc.includes('id="ndxFit"'));
});

test('HTML export with Hide IPs has no IPv4 anywhere', () => {
  const doc = X.buildHtml({ svg: SVG, css: '', legend: '', footer: `${FOOTER} 203.0.113.9`, meta: { ...META, adom: '198.51.100.1', hideIps: true } });
  assert.ok(!/\b(?:\d{1,3}\.){3}\d{1,3}\b/.test(doc));
  assert.ok(doc.includes('IP addresses hidden'));
  assert.ok(doc.includes('M10.5,20.25'), 'SVG path data untouched');
});

test('header text and footer are escaped; CSS cannot close the style element', () => {
  const doc = X.buildHtml({ svg: '', css: 'a{} </style><script>alert(1)</script>', legend: '', footer: '<b>x</b>', meta: { adom: '<img src=x>', firewalls: ['"><script>'] } });
  assert.ok(!doc.includes('<img src=x>'));
  assert.ok(!doc.includes('"><script>'));
  assert.ok(doc.includes('&lt;b&gt;x&lt;/b&gt;'));
  assert.ok(!doc.includes('</style><script>alert(1)'));
});

test('pageSlices keeps one scale and covers the whole width', () => {
  assert.deepStrictEqual(X.pageSlices({ x: 0, y: 0, w: 880, h: 600 }, 1260), [{ x: 0, y: 0, w: 880, h: 600 }]);
  const pages = X.pageSlices({ x: 0, y: 0, w: 2600, h: 900 }, 1260);
  assert.strictEqual(pages.length, 3);
  assert.ok(pages.every((p) => p.w === 1260 && p.h === 900));
  assert.deepStrictEqual(pages.map((p) => p.x), [0, 1260, 2520]);
  assert.deepStrictEqual(X.pageSlices({ x: 0, y: 0, w: 0, h: 10 }, 100), []);
});

test('print document: one section per page, footer on every page, landscape', () => {
  const doc = X.buildPrint({ pages: [SVG, SVG], css: '', legend: '', footer: FOOTER, meta: { ...META, hideIps: true } });
  assert.ok(doc.includes('@page { size: landscape'));
  assert.strictEqual(doc.split('<section class="nd-print-page">').length - 1, 2);
  assert.ok(doc.includes('page 1 of 2') && doc.includes('page 2 of 2'));
  assert.ok(doc.includes(`<footer class="nd-print-footer">${FOOTER.replace(/&/g, '&amp;')}</footer>`));
  assert.ok(doc.includes('.nd-print-footer { position: fixed'));
  assert.ok(!doc.includes('192.0.2.1'));
});

test('print document with one page has no page count', () => {
  const doc = X.buildPrint({ pages: [SVG], footer: FOOTER, meta: META });
  assert.ok(!doc.includes('page 1 of'));
  assert.ok(doc.includes(FOOTER));
});
