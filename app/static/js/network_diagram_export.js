/* Network Diagram export: build a self-contained HTML file or a print document.
 *
 * Pure string builders with no DOM access, so tests/js/network_diagram_export.test.js
 * can run them under Node. app/static/js/network_diagram.js gathers the SVG, CSS
 * and legend from the page and calls these.
 *
 * Every format carries the handling footer (NETWORK_DIAGRAM_FOOTER). With Hide IPs
 * on, every IPv4 address in the finished document is replaced by x.x.x.x, so
 * nothing the drawing missed can slip through.
 */
(function (root) {
  "use strict";

  const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;

  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function scrubIps(text) {
    return String(text == null ? "" : text).replace(IPV4, "x.x.x.x");
  }

  function pad(n) {
    return String(n).padStart(2, "0");
  }

  function stamp(date) {
    return (
      `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}` +
      `-${pad(date.getHours())}${pad(date.getMinutes())}`
    );
  }

  function fileName(adom, date, ext) {
    const safe = String(adom || "adom").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "");
    return `network-diagram-${safe || "adom"}-${stamp(date)}.${ext || "html"}`;
  }

  // CSS goes inside <style>; never let it close the element early.
  function safeCss(css) {
    return String(css || "").replace(/<\//g, "<\\/");
  }

  // Horizontal page slices of the drawing for print: same width on every page
  // so every page prints at the same scale.
  function pageSlices(bounds, sliceW) {
    if (!bounds || bounds.w <= 0 || bounds.h <= 0) return [];
    if (!sliceW || bounds.w <= sliceW) return [{ x: bounds.x, y: bounds.y, w: bounds.w, h: bounds.h }];
    const out = [];
    for (let x = bounds.x; x < bounds.x + bounds.w; x += sliceW) {
      out.push({ x, y: bounds.y, w: sliceW, h: bounds.h });
    }
    return out;
  }

  function metaLines(meta) {
    const m = meta || {};
    const fws = (m.firewalls || []).join(", ");
    const mode = m.mode === "live" ? "Live link status" : "FortiManager config";
    const first = [`ADOM ${m.adom || ""}`, mode, fws ? `Firewalls: ${fws}` : ""].filter(Boolean).join(" · ");
    const second = [
      m.generated ? `${m.mode === "live" ? "Live state read" : "Config read"} ${m.generated}` : "",
      m.exportedAt ? `Exported ${m.exportedAt}` : "",
      m.exportedBy ? `by ${m.exportedBy}` : "",
      m.hideIps ? "IP addresses hidden" : "",
    ]
      .filter(Boolean)
      .join(" · ");
    return [first, second];
  }

  const BASE_CSS = `
html, body { margin: 0; background: var(--bg, #fff); color: var(--text, #111);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
.nd-export { padding: 16px 20px 56px; }
.nd-export h1 { font-size: 18px; margin: 0 0 4px; }
.nd-export-meta { font-size: 12px; color: var(--text-muted, #555); margin: 2px 0; }
.nd-export-banner { font-size: 12px; font-weight: 600; color: var(--danger, #b00); margin: 8px 0; }
.nd-export-canvas { border: 1px solid var(--border, #ccc); border-radius: 8px; height: 72vh; overflow: hidden;
  background: var(--surface, #fff); margin-top: 8px; touch-action: none; }
.nd-export-canvas svg { width: 100%; height: 100%; display: block; cursor: grab; }
.nd-export-tools { margin-top: 8px; font-size: 12px; color: var(--text-muted, #555); }
.nd-export-tools button { font: inherit; padding: 2px 10px; margin-right: 6px; }
.nd-export-footer { position: fixed; left: 0; right: 0; bottom: 0; padding: 8px 20px;
  background: var(--surface, #fff); border-top: 1px solid var(--border, #ccc);
  font-size: 12px; font-weight: 600; color: var(--danger, #b00); }
`;

  // Wheel to zoom, drag to pan, Fit to reset. Inline so the file works offline.
  const ZOOM_SCRIPT = `
(function () {
  var svg = document.querySelector(".nd-export-canvas svg");
  if (!svg) return;
  var home = svg.getAttribute("viewBox").split(/\\s+/).map(Number);
  var v = home.slice();
  function apply() { svg.setAttribute("viewBox", v.join(" ")); }
  function point(ev) {
    var r = svg.getBoundingClientRect();
    return [v[0] + ((ev.clientX - r.left) / r.width) * v[2], v[1] + ((ev.clientY - r.top) / r.height) * v[3]];
  }
  function zoom(f, p) {
    var w = Math.min(Math.max(v[2] * f, 200), home[2] * 4), h = v[3] * (w / v[2]);
    p = p || [v[0] + v[2] / 2, v[1] + v[3] / 2];
    v = [p[0] - ((p[0] - v[0]) * w) / v[2], p[1] - ((p[1] - v[1]) * h) / v[3], w, h];
    apply();
  }
  svg.addEventListener("wheel", function (ev) { ev.preventDefault(); zoom(ev.deltaY > 0 ? 1.15 : 1 / 1.15, point(ev)); }, { passive: false });
  var drag = null;
  svg.addEventListener("pointerdown", function (ev) { drag = { x: ev.clientX, y: ev.clientY, v: v.slice() }; });
  window.addEventListener("pointerup", function () { drag = null; });
  window.addEventListener("pointermove", function (ev) {
    if (!drag) return;
    var r = svg.getBoundingClientRect();
    v = [drag.v[0] - ((ev.clientX - drag.x) / r.width) * drag.v[2], drag.v[1] - ((ev.clientY - drag.y) / r.height) * drag.v[3], drag.v[2], drag.v[3]];
    apply();
  });
  document.getElementById("ndxIn").onclick = function () { zoom(1 / 1.25); };
  document.getElementById("ndxOut").onclick = function () { zoom(1.25); };
  document.getElementById("ndxFit").onclick = function () { v = home.slice(); apply(); };
})();
`;

  /**
   * A standalone HTML page: header, the drawing (zoom and pan), legend, footer.
   * opts: {svg, css, legend, footer, meta, live}
   *   svg and legend are serialized markup from the page; css is gathered style
   *   rules; footer and meta values are plain text and are escaped here.
   */
  function buildHtml(opts) {
    const o = opts || {};
    const meta = Object.assign({}, o.meta);
    const [line1, line2] = metaLines(meta);
    const footer = escapeHtml(o.footer || "");
    const title = escapeHtml(`Network diagram · ${meta.adom || ""}`);
    const doc = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>${title}</title>
<style>${safeCss(o.css)}
${BASE_CSS}</style>
</head>
<body class="${o.live ? "nd-mode-live" : ""}">
<main class="nd-export">
<h1>Network diagram</h1>
<div class="nd-export-meta">${escapeHtml(line1)}</div>
<div class="nd-export-meta">${escapeHtml(line2)}</div>
<div class="nd-export-banner">${footer}</div>
<div class="nd-export-canvas">${o.svg || ""}</div>
<div class="nd-export-tools"><button type="button" id="ndxOut" aria-label="Zoom out">&minus;</button><button type="button" id="ndxIn" aria-label="Zoom in">+</button><button type="button" id="ndxFit">Fit</button> Wheel zooms, drag pans.</div>
${o.legend || ""}
</main>
<footer class="nd-export-footer">${footer}</footer>
<script>${ZOOM_SCRIPT}</script>
</body>
</html>
`;
    return meta.hideIps ? scrubIps(doc) : doc;
  }

  const PRINT_CSS = `
@page { size: landscape; margin: 1cm; }
html, body { margin: 0; background: #fff; color: #111;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  -webkit-print-color-adjust: exact; print-color-adjust: exact; }
.nd-print-page { break-after: page; page-break-after: always; }
.nd-print-page:last-of-type { break-after: auto; page-break-after: auto; }
.nd-print-page h1 { font-size: 14pt; margin: 0 0 2pt; }
.nd-print-meta { font-size: 8.5pt; color: #444; margin: 0 0 2pt; }
.nd-print-page svg { display: block; width: 100%; height: auto; max-height: 14cm; margin-top: 4pt; }
.nd-print-page .nd-legend { margin-top: 4pt; font-size: 8pt; }
.nd-print-footer { position: fixed; left: 0; right: 0; bottom: 0; font-size: 8.5pt; background: #fff;
  font-weight: 600; color: #b00; border-top: 0.5pt solid #999; padding-top: 3pt; }
`;

  /**
   * A print document (landscape, one drawing slice per page, footer on every page).
   * opts: {pages: [svg markup], css, legend, footer, meta, live}
   */
  function buildPrint(opts) {
    const o = opts || {};
    const meta = Object.assign({}, o.meta);
    const [line1, line2] = metaLines(meta);
    const pages = (o.pages && o.pages.length ? o.pages : [""]).map((svg, i, all) => {
      const of = all.length > 1 ? ` · page ${i + 1} of ${all.length}` : "";
      return `<section class="nd-print-page">
<h1>Network diagram${escapeHtml(of)}</h1>
<div class="nd-print-meta">${escapeHtml(line1)}</div>
<div class="nd-print-meta">${escapeHtml(line2)}</div>
${svg}
${o.legend || ""}
</section>`;
    });
    const doc = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>${escapeHtml(`Network diagram · ${meta.adom || ""}`)}</title>
<style>${safeCss(o.css)}
${PRINT_CSS}</style>
</head>
<body class="${o.live ? "nd-mode-live" : ""}">
<footer class="nd-print-footer">${escapeHtml(o.footer || "")}</footer>
${pages.join("\n")}
</body>
</html>
`;
    return meta.hideIps ? scrubIps(doc) : doc;
  }

  const api = { escapeHtml, scrubIps, stamp, fileName, pageSlices, metaLines, buildHtml, buildPrint };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.NdExport = api;
})(typeof window !== "undefined" ? window : this);
