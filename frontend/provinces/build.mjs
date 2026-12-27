// Builds the province outlines the country map draws when it is zoomed in
// (frontend/static/vendor/provinces: index.json and one <CC>.json per country).
//
// Source: Natural Earth "Admin 1 – States, Provinces" 1:10m (public domain), dissolved to
// the first level ISO 3166-2 (and the GeoIP databases) use, and projected onto the
// @svg-maps/world map. Run it only to refresh the outlines:
//
//   npm install --no-save mapshaper@0.8.33 iso-3166@4.4.0
//   curl -LO https://naturalearth.s3.amazonaws.com/10m_cultural/ne_10m_admin_1_states_provinces.zip
//   unzip ne_10m_admin_1_states_provinces.zip -d ne
//   node build.mjs ne/ne_10m_admin_1_states_provinces.shp ../static/vendor/provinces
import { mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import mapshaper from 'mapshaper';
import { iso31662 } from 'iso-3166';

const [shp, outDir] = process.argv.slice(2);
if (!outDir) throw new Error('usage: node build.mjs <admin_1 .shp> <output folder>');

// The world map is a Mercator projection. These factors were fitted to the bounding boxes
// of its countries (median error 0.05 of its 1010 x 666 units).
const X = (lon) => 2.806438 * lon + 474.89536;
const Y = (lat) => -159.90303 * Math.log(Math.tan(Math.PI / 4 + (lat * Math.PI) / 360)) + 462.92528;
const WRAP = -169.15; // the map's left edge: land west of it is drawn on the right

// Natural Earth lists a lower level than ISO's first one here.
const PARENT = {
  BE: { VAN: 'VLG', VBR: 'VLG', VLI: 'VLG', VOV: 'VLG', VWV: 'VLG', WBR: 'WAL', WHT: 'WAL', WLG: 'WAL', WLX: 'WAL', WNA: 'WAL' },
  FR: { 75: 'IDF' },
  IT: { AO: '23', CI: '88', OT: '88', VS: '88', OG: '88' },
  IR: { '01': '03', '02': '04', '08': '14', 13: '11', 18: '17', 29: '29', 31: '28' },
  PH: { MNL: '00', MAG: '14' },
};
const UK = { England: 'ENG', Scotland: 'SCT', Wales: 'WLS', 'Northern Ireland': 'NIR' };
// Codes ISO replaced since the Natural Earth release: old -> current.
const RENAMED = {
  CZ: { PR: '10' },
  IN: { UT: 'UK', OR: 'OD', CT: 'CG', TG: 'TS' },
  MX: { DIF: 'CMX' },
  NO: { '01': '31', '02': '32', '04': '34', '05': '34', '06': '33', '07': '39', '08': '40', '09': '42', 10: '42', 12: '46', 14: '46', 16: '50', 17: '50', 19: '55', 20: '56' },
  PL: { LD: '10', MA: '12' },
  TW: { TPQ: 'NWT' },
  ZA: { GT: 'GP', NL: 'KZN' },
};
const NAMES = {
  NO: { 31: 'Østfold', 32: 'Akershus', 33: 'Buskerud', 34: 'Innlandet', 39: 'Vestfold', 40: 'Telemark', 42: 'Agder', 46: 'Vestland', 50: 'Trøndelag', 55: 'Troms', 56: 'Finnmark' },
};
// Codes older database releases may still use for the same place: current -> others.
const ALIAS = {
  FR: { '20R': 'COR' },
  CN: { BJ: '11', TJ: '12', HE: '13', SX: '14', NM: '15', LN: '21', JL: '22', HL: '23', SH: '31', JS: '32', ZJ: '33', AH: '34', FJ: '35', JX: '36', SD: '37', HA: '41', HB: '42', HN: '43', GD: '44', GX: '45', HI: '46', CQ: '50', SC: '51', GZ: '52', YN: '53', XZ: '54', SN: '61', GS: '62', QH: '63', NX: '64', XJ: '65' },
};
// Places with a country code of their own, on the world map and in the GeoIP databases.
const OVERSEAS = /^(FR-(GF|GP|MQ|RE|YT|97\d)|NL-(AW|BQ\d|CW|SX)|NO-2[12])/;
// ISO renumbered these, so an old code can now name another place: go by name only.
const BY_NAME = ['IR', 'UG'];
// Most of these countries' land has no first-level ISO code in the source: they stay whole.
const WHOLE = ['BA'];
const MIN_COUNTRY = 1.5; // map units: smaller countries can't be split readably at any zoom

const fold = (s) => String(s || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase()
  .replace(/\b(kraj|region|province|county|oblast|oblysy|voivodeship|maakond|departamento|department)\b/g, '').replace(/[^a-z0-9]/g, '');
const iso = new Map(iso31662.map((e) => [e.code, e]));
const byName = new Map(iso31662.map((e) => [`${e.code.slice(0, 2)}:${fold(e.name)}`, e.code]));

// resolve maps a Natural Earth row to { cc, code, alias } or null when ISO has no such place.
function resolve(p) {
  const src = String(p.iso_3166_2 || '').trim();
  // The ISO code decides the country (Crimea is UA-43).
  const cc = src.slice(0, 2);
  if (!/^[A-Z]{2}-/.test(src) || OVERSEAS.test(src)) return null;
  const old = src.slice(3);
  if (cc === 'GB') return UK[p.geonunit] ? { cc, code: UK[p.geonunit] } : null;
  const up = PARENT[cc] && PARENT[cc][old];
  if (up) return { cc, code: up };
  const renamed = RENAMED[cc] && RENAMED[cc][old];
  if (renamed) return { cc, code: renamed, alias: old };
  let hit = iso.has(src) && !BY_NAME.includes(cc) ? src : '';
  if (!hit) {
    for (const n of [p.name, p.name_local, p.name_en, p.gn_name, p.woe_name, ...String(p.name_alt || '').split('|')]) {
      if (fold(n) && (hit = byName.get(`${cc}:${fold(n)}`) || '')) break;
    }
  }
  if (!hit) return null;
  let e = iso.get(hit);
  while (e.parent.includes('-') && iso.has(e.parent)) e = iso.get(e.parent);
  const code = e.code.slice(3);
  return { cc, code, alias: hit !== src && !BY_NAME.includes(cc) ? old : undefined };
}

const read = await mapshaper.applyCommands(`-i ${shp} encoding=utf8 -o rows.json format=json`);
const rows = JSON.parse(read['rows.json']);
const total = {};
const lost = {};
const aliases = {};
const keys = rows.map((p) => {
  const cc = String(p.iso_3166_2 || '').slice(0, 2);
  const own = !/~|^$/.test(p.iso_3166_2 || '') && !OVERSEAS.test(p.iso_3166_2); // "~" codes are Natural Earth's (islets, disputed land)
  if (own) total[cc] = (total[cc] || 0) + 1;
  const r = resolve(p);
  if (!r) { if (own) (lost[cc] = lost[cc] || []).push(p.name || p.iso_3166_2); return ''; }
  const key = `${r.cc}-${r.code}`;
  if (r.alias && r.alias !== r.code) (aliases[key] = aliases[key] || new Set()).add(r.alias);
  return key;
});
const topo = await mapshaper.applyCommands(
  `-i ${shp} encoding=utf8 -filter-fields ne_id -join keys.csv keys=ne_id,ne_id string-fields=key -filter "!!key" -dissolve key -simplify visvalingam weighted interval=2500 keep-shapes -clean -o out.json format=geojson precision=0.0001`,
  { 'keys.csv': `ne_id,key\n${rows.map((p, i) => `${p.ne_id},${keys[i]}`).join('\n')}` });
const features = JSON.parse(topo['out.json']).features;

const countries = {};
for (const f of features) {
  if (!f.geometry) continue;
  const [cc, code] = [f.properties.key.slice(0, 2), f.properties.key.slice(3)];
  const polys = f.geometry.type === 'Polygon' ? [f.geometry.coordinates] : f.geometry.coordinates;
  const rings = [];
  let area = 0;
  for (const poly of polys) {
    // The world map leaves out the Aleutian Islands beyond 180 degrees.
    const east = Math.max(...poly[0].map((c) => c[0]));
    if (cc === 'US' && (east > 0 || east < WRAP)) continue;
    const wrap = east < WRAP;
    poly.forEach((ring, i) => {
      const pts = ring.map(([lon, lat]) => [X(wrap ? lon + 360 : lon), Y(lat)]);
      let a = 0;
      for (let k = 1; k < pts.length; k++) a += pts[k - 1][0] * pts[k][1] - pts[k][0] * pts[k - 1][1];
      area += (i ? -1 : 1) * Math.abs(a / 2);
      rings.push(pts);
    });
  }
  if (rings.length) (countries[cc] = countries[cc] || []).push({ code, rings, area });
}

// Relative path data with 2 decimals (3 for small countries).
function pathOf(rings, digits) {
  const m = 10 ** digits;
  const num = (v) => String(v / m).replace(/^(-?)0\./, '$1.');
  let d = '';
  for (const ring of rings) {
    let px = 0; let py = 0; let seg = '';
    ring.slice(0, -1).forEach(([x, y], i) => {
      const [ix, iy] = [Math.round(x * m), Math.round(y * m)];
      if (i && ix === px && iy === py) return;
      const [a, b] = [num(i ? ix - px : ix), num(i ? iy - py : iy)];
      seg += `${i ? 'l' : 'M'}${a}${b.startsWith('-') ? '' : ' '}${b}`;
      px = ix; py = iy;
    });
    if ((seg.match(/l/g) || []).length > 1) d += `${seg}z`;
  }
  return d;
}

mkdirSync(outDir, { recursive: true });
for (const f of readdirSync(outDir)) if (f.endsWith('.json')) rmSync(join(outDir, f));
const index = {};
const skipped = [];
for (const cc of Object.keys(countries).sort()) {
  const list = countries[cc].sort((a, b) => a.code.localeCompare(b.code));
  const size = Math.sqrt(list.reduce((a, p) => a + p.area, 0));
  // Countries with too many source shapes without a current ISO code stay whole, too.
  if (WHOLE.includes(cc) || list.length < 2 || size < MIN_COUNTRY || (lost[cc] || []).length > total[cc] * 0.15) { skipped.push(cc); continue; }
  const out = {};
  for (const p of list) {
    const key = `${cc}-${p.code}`;
    const d = pathOf(p.rings, size < 20 ? 3 : 2);
    if (!d) continue;
    const alias = [...(aliases[key] || []), ...((ALIAS[cc] && ALIAS[cc][p.code]) ? [ALIAS[cc][p.code]] : [])];
    const name = (NAMES[cc] && NAMES[cc][p.code]) || (iso.get(key) || { name: p.code }).name;
    out[p.code] = { n: name, ...(alias.length ? { a: alias } : {}), d };
  }
  const pts = list.flatMap((p) => p.rings.flat());
  const ext = (i, f) => pts.reduce((a, p) => f(a, p[i]), pts[0][i]);
  const areas = list.map((p) => p.area).sort((a, b) => a - b);
  const r1 = (v) => Math.round(v * 10) / 10;
  index[cc] = { b: [ext(0, Math.min), ext(1, Math.min), ext(0, Math.max), ext(1, Math.max)].map(r1), s: r1(size), p: r1(Math.sqrt(areas[areas.length >> 1])) };
  writeFileSync(join(outDir, `${cc}.json`), `${JSON.stringify(out)}\n`);
}
writeFileSync(join(outDir, 'index.json'), `${JSON.stringify(index)}\n`);
console.log(`${Object.keys(index).length} countries; whole: ${skipped.join(' ')}`);
for (const cc of Object.keys(lost).sort()) if (index[cc]) console.log(`${cc}: no ISO code for ${lost[cc].join(', ')}`);
