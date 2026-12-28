// Turns the HTML of one page into a tree of tabs, cards, sections, settings and actions.
import { run, p5, HOLE } from './source.mjs';
// An id built at run time (one per row) is no use for finding the element: treat it as missing.
const attr = (n, k) => {
  const v = (n.attrs || []).find((a) => a.name === k)?.value;
  return v?.includes(HOLE) && (k === 'id' || k === 'for') ? '' : v?.replaceAll(HOLE, '');
};
const cls = (n) => (attr(n, 'class') || '').split(/\s+/);
const has = (n, c) => cls(n).includes(c);
const NOUN = new Set(['info', 'svg', 'menu', 'style']);
function text(n, skip = () => false) {
  if (n.nodeName === '#text') return n.value;
  if (NOUN.has(n.tagName) || skip(n)) return '';
  return (n.childNodes || []).map((c) => text(c, skip)).join('');
}
const clean = (s) =>
  s
    .replace(/\u0001/g, ' ')
    .replace(/\((not found|none found|needs[^)]*)\)|- plugin missing/g, '')
    .replace(/[\u2753\u26A0\uFE0F]/g, '')
    .replace(/\s+/g, ' ')
    .replace(/\s+([,)]|\.(?=\s|$))/g, '$1')
    .replace(/\(\s*\)/g, '')
    .replace(/[\s:·]+$/, '')
    .replace(/^[\s+▾↻←…]+/, '')
    .trim();
const find = (n, p) => {
  for (const c of n.childNodes || []) {
    if (c.tagName && p(c)) return c;
    const r = find(c, p);
    if (r) return r;
  }
  return null;
};
const all = (n, p, o = []) => {
  for (const c of n.childNodes || []) {
    if (c.tagName && p(c)) o.push(c);
    all(c, p, o);
  }
  return o;
};
const CTRL = new Set(['input', 'select', 'textarea']);
const badge = (n) =>
  CTRL.has(n.tagName) ||
  n.tagName === 'button' ||
  has(n, 'badge') ||
  has(n, 'src-chip') ||
  n.tagName === 'option' ||
  n.tagName === 'p' ||
  (n.tagName === 'span' && (has(n, 'small') || has(n, 'hidden')));
const infoOf = (n) => {
  const i = find(n, (c) => c.tagName === 'info') || find(n, (c) => has(c, 'info-btn'));
  return i ? clean(i.tagName === 'info' ? text2(i) : attr(i, 'data-info') || '') : '';
};
const text2 = (n) => (n.nodeName === '#text' ? n.value : (n.childNodes || []).map(text2).join(''));
const SKIPBTN =
  /^(unknown, : all|bulk actions.*|clear selection|clear all|‹ all countries|features.*|contents|previous|prev|[^\w]*|cancel|close|save|ok|back|next|search|refresh|copy|×|✕|\+|−|-|…|⋯|reset|clear)?$|^save\b/i;
const p5text = (h) => text(p5.parseFragment(h));
export const warn = [];
function walk(n, node) {
  for (const c of n.childNodes || []) {
    if (!c.tagName || c.tagName === 'info' || c.tagName === 'menu') continue;
    if (has(c, 'tabs')) {
      for (const b of all(c, (x) => x.tagName === 'button' && attr(x, 'data-tab')))
        (node.tabNames ??= {})[attr(b, 'data-tab')] = clean(text(b, badge2));
      continue;
    }
    if (attr(c, 'data-pane') && has(c, 'tab-pane')) {
      const k = attr(c, 'data-pane');
      const t = { t: 'tab', k, name: node.tabNames?.[k] || k, kids: [] };
      node.kids.push(t);
      walk(c, t);
      continue;
    }
    if (has(c, 'card') || has(c, 'log-fold')) {
      const h = find(c, (x) => /^h[234]$/.test(x.tagName));
      const t = { t: 'card', id: attr(c, 'id'), name: h ? clean(text(h, badge)) : '', info: h ? infoOf(h) : '', kids: [] };
      walk(c, t);
      if (t.name) node.kids.push(t);
      else if (t.id && t.kids.length) {
        node.kids.push(...t.kids);
      } else node.kids.push(...t.kids);
      continue;
    }
    if (c.tagName === 'fieldset') {
      const h = (c.childNodes || []).find((x) => x.tagName === 'legend');
      if (h) {
        const t = { t: 'section', name: clean(text(h, badge)), info: infoOf(h), kids: [] };
        walk(c, t);
        node.kids.push(t);
        continue;
      }
    }
    if (c.tagName === 'legend') continue;
    if (c.tagName === 'label') {
      const name = clean(text(c, badge));
      let ctl = find(c, (x) => CTRL.has(x.tagName));
      const id = attr(c, 'for') || '';
      if (!ctl) {
        const sib = c.parentNode.childNodes.filter((x) => x.tagName);
        for (const x of sib.slice(sib.indexOf(c) + 1)) {
          if (x.tagName === 'label') break;
          ctl = CTRL.has(x.tagName) ? x : find(x, (y) => CTRL.has(y.tagName));
          if (ctl) break;
        }
      }
      // A bare on/off switch in a card header has no text of its own.
      if (/\w/.test(name) || (ctl && has(c, 'switch'))) addSetting(node, name || 'Enabled', ctl, id, infoOf(c));
      continue;
    }
    if (c.tagName === 'summary') {
      const rest = c.parentNode.childNodes;
      const ctl = rest
        .filter((x) => x.tagName)
        .slice(1)
        .map((x) => (CTRL.has(x.tagName) ? x : null))
        .find(Boolean);
      if (ctl) addSetting(node, clean(text(c, badge)), ctl, '', infoOf(c));
      continue;
    }
    // Controls named only by aria-label (file pickers, add lists); row checkboxes and filters are left out.
    if (CTRL.has(c.tagName) && !c.used && attr(c, 'id') && attr(c, 'aria-label') && !/^(select|filter)\b/i.test(attr(c, 'aria-label'))) {
      addSetting(node, clean(attr(c, 'aria-label')), c, '', '');
      continue;
    }
    if ((c.tagName === 'button' || (c.tagName === 'a' && has(c, 'btn'))) && !has(c, 'info-btn') && !has(c, 'tab-btn')) {
      const name = clean(text(c, badge2));
      if (name && !SKIPBTN.test(name) && name.length < 60) node.kids.push({ t: 'action', name, id: attr(c, 'id') || '', kids: [] });
      continue;
    }
    if (/^h[34]$/.test(c.tagName) && (has(c, 'sub-head') || node.t === 'dialog' || node.t === 'tab')) {
      const nm = clean(text(c, badge));
      if (nm) node.kids.push({ t: 'heading', name: nm, kids: [] });
    }
    walk(c, node);
  }
}
function addSetting(node, name, ctl, forId, info) {
  const id = forId || (ctl && attr(ctl, 'id')) || '';
  if (!(ctl || id) || /bulk actions$|^Show where each line/.test(name)) return;
  const s = { t: 'setting', name, id, info, kids: [] };
  if (ctl) ctl.used = true;
  if (ctl && ctl.tagName === 'select') {
    // Choices with text only known at run time are left out.
    const texts = all(ctl, (x) => x.tagName === 'option').map((x) => text(x).replace(/\([^()]*\u0001[^()]*\)/g, ''));
    const o = [
      ...new Set(
        texts
          .filter((x) => !x.includes(HOLE))
          .map(clean)
          .filter(Boolean),
      ),
    ];
    if (o.length > 1 && o.length <= 9) s.opts = o;
    else if (o.length > 9) s.opts = [`${o.length} choices`];
  }
  if (ctl && attr(ctl, 'type') === 'checkbox') s.kind = 'toggle';
  node.kids.push(s);
}
const badge2 = (n) => has(n, 'badge') || has(n, 'tab-dot') || has(n, 'tab-plugin');
function dedupe(node) {
  const seen = new Set();
  node.kids = node.kids.filter((k) => {
    const key = k.t + '|' + k.name + '|' + (k.t === 'setting' ? k.id : '');
    if (k.kids.length === 0 && seen.has(key)) return false;
    seen.add(key);
    return true;
  }); // merge same-named containers
  const m = [];
  for (const k of node.kids) {
    const p = ['card', 'section', 'tab'].includes(k.t) && m.find((x) => x.t === k.t && x.name === k.name && (x.id || '') === (k.id || ''));
    if (p) p.kids.push(...k.kids);
    else m.push(k);
  }
  node.kids = m;
  node.kids.forEach(dedupe);
  return node;
}
export function page(name, extra = []) {
  const sinks = run([name, ...extra]);
  const parse = (h) => p5.parseFragment(h.replace(/<(tr|td|th|tbody|thead)\b/g, '<div').replace(/<\/(tr|td|th|tbody|thead)>/g, '</div>'));
  const root = { nodeName: '#root', childNodes: [] };
  const mains = sinks.filter((s) => !s.dialog);
  const by = (id) => find(root, (x) => attr(x, 'id') === id);
  const dialogs = [];
  let host = root;
  const done = new Set();
  for (const s of sinks) {
    const key = (s.id || '') + s.html;
    if (done.has(key)) continue;
    done.add(key);
    const frag = parse(s.html);
    if (s.dialog) {
      const d = { nodeName: '#root', childNodes: frag.childNodes, title: clean(p5text(s.title)), line: s.line, fn: s.fn };
      dialogs.push(d);
      root.childNodes.push({ nodeName: 'dlg', tagName: 'dlg', attrs: [], childNodes: frag.childNodes, dlg: d });
      continue;
    }
    if (['build-sticky', 'topbar-pending', 'sidebar-tunnel'].includes(s.id)) continue;
    const t = s.id && by(s.id);
    if (t) {
      t.childNodes.push(...frag.childNodes);
    } else {
      const w = { nodeName: 'x', tagName: 'x', attrs: [], childNodes: frag.childNodes, line: s.line, sid: s.id };
      w.late = !(s.main || s.id === 'main-content');
      root.childNodes.push(w);
      if (w.late && /<(label|legend|h3)/.test(s.html)) warn.push(`${name}: line ${s.line} target ${s.id} unplaced`);
    }
  }
  const names = {};
  for (const b of all(root, (x) => x.tagName === 'button' && attr(x, 'data-tab'))) names[attr(b, 'data-tab')] ??= clean(text(b, badge2));
  const main = { t: 'page', kids: [], tabNames: names };
  for (const c of root.childNodes) if (!c.dlg && !c.late) walk({ childNodes: [c] }, main);
  const D = dialogs.map((d) => {
    const n = {
      t: 'dialog',
      name: d.title || '',
      fn: d.fn,
      line: d.line,
      kids: [],
      tabNames: Object.fromEntries(
        all(d, (x) => x.tagName === 'button' && attr(x, 'data-tab')).map((b) => [attr(b, 'data-tab'), clean(text(b, badge2))]),
      ),
    };
    walk(d, n);
    return dedupe(n);
  });
  return { main: dedupe(main), dialogs: D };
}
