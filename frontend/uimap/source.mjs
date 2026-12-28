// Reads the UI out of app.js without running it: finds what each render function writes to
// the page (innerHTML, morphHTML, openOverlay) and flattens those templates into plain HTML.
// Both branches of a condition are kept; text only known at run time becomes HOLE.
import fs from 'node:fs';
import * as acorn from 'acorn';
import * as p5 from 'parse5';
const SRC = new URL('../static/js/app.js', import.meta.url);
const code = fs.readFileSync(SRC, 'utf8');
const ast = acorn.parse(code, { ecmaVersion: 'latest', locations: true });
const isN = (n) => n && typeof n.type === 'string';
const kids = (n) =>
  Object.entries(n)
    .filter(([k]) => k !== 'loc')
    .flatMap(([, v]) => (Array.isArray(v) ? v.filter(isN) : isN(v) ? [v] : []));
const fns = new Map(),
  vars = new Map(),
  sets = new Map();
const scopeOf = new Map();
(function walk(n, scope) {
  scopeOf.set(n, scope);
  if (/Function/.test(n.type)) {
    if (n.id) add(fns, n.id.name, n, scope);
    scope = [n, ...scope];
  }
  if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.init) {
    if (/Function/.test(n.init.type)) add(fns, n.id.name, n.init, scope);
    else add(vars, n.id.name, n.init, scope);
  }
  if (n.type === 'AssignmentExpression' && ['=', '+='].includes(n.operator) && n.left.type === 'Identifier')
    add(sets, n.left.name, n.right, scope);
  if (n.type === 'VariableDeclarator' && n.id.type === 'ArrayPattern' && n.init && n.init.type === 'MemberExpression')
    n.id.elements.forEach((e, i) => e && e.type === 'Identifier' && add(vars, e.name, { type: 'Pick', i, src: n.init, loc: n.loc }, scope));
  kids(n).forEach((k) => walk(k, scope));
})(ast, []);
function add(m, name, node, scope) {
  if (!m.has(name)) m.set(name, []);
  m.get(name).push({ node, owner: scope[0] || null });
}
function lookup(m, name, at) {
  const l = m.get(name);
  if (!l) return null;
  const sc = scopeOf.get(at) || [];
  for (const s of [...sc, null]) {
    const h = l.find((e) => e.owner === s);
    if (h) return h.node;
  }
  return l.length === 1 && !l[0].owner ? l[0].node : null;
}
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');
const prop = (o, k) => {
  if (!o || o.type !== 'ObjectExpression') return null;
  const p = o.properties.find((q) => q.key && String(q.key.name ?? q.key.value) === String(k));
  return p ? p.value : null;
};
// resolve to an object/array/literal node
function val(n, env, at, d = 0) {
  if (!n || d > 8) return null;
  if (typeof n === 'string') return { type: 'Literal', value: n };
  if (['ObjectExpression', 'ArrayExpression', 'Literal'].includes(n.type)) return n;
  if (n.type === 'Pick') {
    const a = val(n.src, env, at, d + 1);
    return a && a.type === 'ArrayExpression' ? a.elements[n.i] : null;
  }
  if (n.type === 'Identifier') {
    if (n.name in env) return val(env[n.name], {}, at, d + 1);
    const v = lookup(vars, n.name, at);
    return v ? val(v, env, at, d + 1) : null;
  }
  if (n.type === 'MemberExpression') {
    const o = val(n.object, env, at, d + 1);
    if (!o) return null;
    let k = n.computed ? val(n.property, env, at, d + 1)?.value : n.property.name;
    if (k == null) return null;
    if (o.type === 'ObjectExpression') return prop(o, k) || prop(o, String(k));
    if (o.type === 'ArrayExpression') return o.elements[k] || null;
  }
  return null;
}
const lit = (n) => {
  if (!n) return null;
  if (n.type === 'Literal') return typeof n.value === 'string' ? n.value : String(n.value);
  if (n.type === 'TemplateLiteral' && !n.expressions.length) return n.quasis[0].value.cooked;
  return null;
};
// static array data
function arr(n, at, d = 0, env = {}) {
  if (!n || d > 6) return null;
  {
    const w = ['Identifier', 'MemberExpression'].includes(n.type) ? val(n, env, at) : null;
    if (w && w.type === 'ArrayExpression') return arr(w, at, d + 1);
  }
  if (n.type === 'ArrayExpression')
    return n.elements.flatMap((e) => (e && e.type === 'SpreadElement' ? arr(e.argument, at, d + 1) || [] : [e]));
  if (n.type === 'Identifier') {
    return arr(lookup(vars, n.name, at), at, d + 1);
  }
  if (n.type === 'CallExpression' && n.callee.property) {
    if (['filter', 'sort', 'slice'].includes(n.callee.property.name)) return arr(n.callee.object, at, d + 1);
    if (n.callee.property.name === 'concat')
      return [...(arr(n.callee.object, at, d + 1) || []), ...n.arguments.flatMap((a) => arr(a, at, d + 1) || [])];
    if (n.callee.object.name === 'Object' && ['entries', 'keys'].includes(n.callee.property.name)) {
      let o = n.arguments[0];
      if (o.type === 'Identifier') o = lookup(vars, o.name, at);
      if (o && o.type === 'ObjectExpression')
        return o.properties
          .filter((p) => p.key)
          .map((p) =>
            n.callee.property.name === 'keys'
              ? { type: 'Literal', value: String(p.key.name ?? p.key.value) }
              : { type: 'ArrayExpression', elements: [{ type: 'Literal', value: p.key.name ?? p.key.value }, p.value] },
          );
    }
  }
  if (n.type === 'LogicalExpression') return arr(n.left, at, d + 1, env) || arr(n.right, at, d + 1, env);
  if (n.type === 'ConditionalExpression') return arr(n.consequent, at, d + 1) || arr(n.alternate, at, d + 1);
  return null;
}
function bind(param, val, env) {
  if (!param) return;
  if (param.type === 'AssignmentPattern') {
    bind(param.left, val || param.right, env);
    return;
  }
  if (param.type === 'Identifier') env[param.name] = val;
  else if (param.type === 'ArrayPattern')
    param.elements.forEach((e, i) => e && bind(e, val && val.type === 'ArrayExpression' ? val.elements[i] : null, env));
  else if (param.type === 'ObjectPattern')
    param.properties.forEach((p) => p.value && bind(p.value, val ? prop(val, p.key.name) : null, env));
}
function returns(f) {
  if (f.body.type !== 'BlockStatement') return [f.body];
  const out = [];
  (function w(n) {
    if (/Function/.test(n.type)) return;
    if (n.type === 'ReturnStatement' && n.argument) out.push(n.argument);
    kids(n).forEach(w);
  })({ type: 'x', b: f.body.body });
  return out;
}
export const HOLE = '\u0001';
const INNER = new Set(['esc', 'trText', 'String', 'toProperCase']);
const busy = new Set();
function assigned(n, env, d) {
  const own = scopeOf.get(n)?.[0];
  if (busy.has(n.name)) return '';
  busy.add(n.name);
  const o = (sets.get(n.name) || [])
    .filter((s) => s.owner === own && ['TemplateLiteral', 'Literal', 'BinaryExpression'].includes(s.node.type))
    .map((s) => flat(s.node, env, d + 1))
    .join('');
  busy.delete(n.name);
  return o;
}
function flat(n, env, d = 0) {
  if (!n || d > 28) return '';
  const f = (x, e = env) => flat(x, e, d + 1);
  switch (n.type) {
    case 'Literal':
      return typeof n.value === 'string' ? n.value : typeof n.value === 'number' ? String(n.value) : '';
    case 'TemplateLiteral':
      return n.quasis.reduce((o, q, i) => {
        o += q.value.cooked;
        if (i >= n.expressions.length) return o;
        const s = f(n.expressions[i]);
        return o + (s || (o.lastIndexOf('<') > o.lastIndexOf('>') && !/\b(id|for)="[^"]*$/.test(o) ? '' : HOLE));
      }, '');
    case 'BinaryExpression':
      return n.operator === '+' ? f(n.left) + f(n.right) : '';
    case 'ConditionalExpression': {
      const a = f(n.consequent),
        b = f(n.alternate);
      if (a.includes('<') || b.includes('<')) return a + (b !== a ? b : '');
      return a || b;
    }
    case 'LogicalExpression': {
      if (n.operator === '&&') return f(n.right);
      return f(n.left) || f(n.right);
    }
    case 'AssignmentExpression':
      return f(n.right);
    case 'AwaitExpression':
      return f(n.argument);
    case 'Identifier': {
      if (n.name in env) {
        const v = env[n.name];
        return v ? (typeof v === 'string' ? v : flat(v, v.__env || env.__up || {}, d + 1)) : '';
      }
      const v = lookup(vars, n.name, n);
      if (v && (lit(v) === '' || v.type === 'TemplateLiteral') && sets.has(n.name) && !busy.has(n.name))
        return f(v, env) + assigned(n, env, d);
      return v &&
        ['TemplateLiteral', 'Literal', 'ConditionalExpression', 'CallExpression', 'BinaryExpression', 'LogicalExpression'].includes(v.type)
        ? f(v, env)
        : v && v.type === 'Pick'
          ? f(val(v, env, n))
          : v
            ? ''
            : assigned(n, env, d);
    }

    case 'MemberExpression': {
      const w = val(n, env, n);
      if (w && w.type === 'Literal') return String(w.value ?? '');
      if (w) return ['ObjectExpression', 'ArrayExpression'].includes(w.type) ? '' : f(w);
      if (n.object.type === 'Identifier' && n.object.name in env && env[n.object.name] && env[n.object.name].type === 'ObjectExpression')
        return f(prop(env[n.object.name], n.property.name));
      return '';
    }
    case 'ArrayExpression':
      return n.elements.map((e) => f(e)).join(' ');
    case 'CallExpression': {
      const c = n.callee,
        name = c.name;
      if (name === 'infoHtml') return ` <info>${esc(f(n.arguments[0]))}</info>`;
      if (name === 'sectionHtml') {
        const o = n.arguments[0];
        return `<fieldset class="fieldset"><legend>${esc(f(prop(o, 'title')))} <info>${esc(f(prop(o, 'info')))}</info></legend>${f(prop(o, 'body'))}</fieldset>`;
      }
      if (name === 'foldCardHtml') {
        const o = n.arguments[0];
        return `<div class="card" id="${esc(f(prop(o, 'id')))}"><h3>${esc(f(prop(o, 'title')))}</h3>${f(prop(o, 'body'))}</div>`;
      }
      if (name === 'opt') return `<option value="${esc(f(n.arguments[0]))}">${esc(f(n.arguments[1]))}</option>`;
      if (
        name === 'needsBadge' ||
        name === 'needsAttr' ||
        name === 'needsInline' ||
        name === 'pluginGate' ||
        name === 'checked' ||
        name === 'timeHtml' ||
        name === 'copyHtml'
      )
        return '';
      if (INNER.has(name)) return esc(f(n.arguments[0]));
      if (name === 'durField') return `<input data-dur id="${esc(f(n.arguments[0]))}">`;
      if (name === 'menuHtml') {
        return '<menu>' + (n.arguments[1] ? f(n.arguments[1]) : '') + '</menu>';
      }
      if (c.type === 'MemberExpression') {
        const m = c.property.name;
        const mf =
          m === 'map' &&
          n.arguments[0] &&
          (/Function/.test(n.arguments[0].type)
            ? n.arguments[0]
            : n.arguments[0].type === 'Identifier' && lookup(fns, n.arguments[0].name, n));
        if (mf) {
          const list = arr(c.object, n, 0, env);
          const fn = mf;
          const run = (v) => {
            const e = { ...env };
            fn.params.forEach((p, i) => bind(p, i ? null : v, e));
            return returns(fn)
              .map((r) => f(r, e))
              .join('');
          };
          return list && list.length && list.length < 90 ? list.map(run).join('') : run(null);
        }
        if (['join', 'replace', 'trim', 'filter', 'concat'].includes(m))
          return f(c.object) + (m === 'concat' ? n.arguments.map((a) => f(a)).join('') : '');
        if (m === 'join') return f(c.object);
        return '';
      }
      const fn = name && lookup(fns, name, n);
      if (fn && d < 22) {
        const e = {};
        fn.params.forEach((p, i) => {
          const a = n.arguments[i];
          let v = a || null;
          const w = a && val(a, env, n);
          if (w && w.type !== 'Literal') v = w;
          else if (a) {
            const s = f(a);
            v = s ? { type: 'Literal', value: s } : null;
          }
          bind(p, v, e);
        });
        const rs = returns(fn).map((r) => f(r, e));
        return [...new Set(rs)].join('');
      }
      return '';
    }
    case 'ObjectExpression': {
      const l = prop(n, 'label') || prop(n, 'l') || prop(n, 'text');
      return l ? `<button>${esc(f(l))}</button>` : '';
    }
    case 'SequenceExpression':
      return f(n.expressions.at(-1));
    case 'SpreadElement':
      return f(n.argument);
  }
  return '';
}
// sinks
function targetId(n, at) {
  if (!n) return null;
  if (n.type === 'Identifier') {
    const v = lookup(vars, n.name, at);
    return v ? targetId(v, at) : null;
  }
  if (n.type === 'LogicalExpression') return targetId(n.left, at);
  if (n.type === 'CallExpression' && n.arguments[0]) {
    const s = lit(n.arguments[0]);
    const m = n.callee.name || (n.callee.property && n.callee.property.name);
    if (m === 'getElementById') return s;
    if (s && /^#[\w-]+$/.test(s)) return s.slice(1);
  }
  return null;
}
const fnName = (n) => (scopeOf.get(n) || []).map((s) => s.id?.name).find(Boolean) || '';
const seenFn = new Set();
export function collect(fn, ids = {}) {
  // list of {id,html}|{dialog,title,html}
  const out = [];
  if (!fn || seenFn.has(fn)) return out;
  seenFn.add(fn);
  (function w(n) {
    if (
      n.type === 'AssignmentExpression' &&
      n.left.type === 'MemberExpression' &&
      ['innerHTML', 'morphHTML'].includes(n.left.property.name)
    ) {
      out.push({
        id: ids[n.left.object.name] || targetId(n.left.object, n),
        line: n.loc.start.line,
        html: flat(n.right, {}),
        main: n.left.object.name === 'main' || n.left.object.name === 'pane',
      });
    }
    if (n.type === 'CallExpression') {
      if (n.callee.name === 'openOverlay')
        out.push({ dialog: true, line: n.loc.start.line, fn: fnName(n), title: flat(n.arguments[0], {}), html: flat(n.arguments[1], {}) });
      else if (n.callee.name) {
        const g = lookup(fns, n.callee.name, n);
        if (g) {
          if (/^open|Dialog$/.test(n.callee.name) && !seenFn.has(g)) {
            const sub = collect(g);
            if (sub.length) out.push(...sub);
          } else if (/^(render|load|draw|show|paint|refresh|fill|bind|logViewer)/.test(n.callee.name)) {
            const e = {};
            g.params.forEach((p, i) => {
              const t = p.type === 'Identifier' && n.arguments[i] && (ids[n.arguments[i].name] || targetId(n.arguments[i], n));
              if (t) e[p.name] = t;
            });
            out.push(...collect(g, e));
          }
        }
      }
    }
    kids(n).forEach(w);
  })(fn.body);
  return out;
}
export function run(names) {
  seenFn.clear();
  return names.flatMap((x) => {
    if (!fns.has(x)) throw new Error('no function ' + x);
    return collect(fns.get(x)[0].node);
  });
}
export { p5, vars };
