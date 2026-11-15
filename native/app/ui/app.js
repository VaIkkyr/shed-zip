'use strict';

const T = window.__TAURI__;
const invoke = (cmd, args) => T.core.invoke(cmd, args);
const listen = (name, cb) => T.event.listen(name, cb);
const dialog = T.dialog || {
  open: (options) => invoke('plugin:dialog|open', { options }),
  save: (options) => invoke('plugin:dialog|save', { options }),
};

const MARGIN = 512 * 1024 * 1024;
const ARCHIVE = /\.(szip|zip|7z|rar)$/i;
const ROW = 34;
const $ = (sel, root = document) => root.querySelector(sel);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

function bytes(n) {
  const a = Math.abs(n), s = n < 0 ? '-' : '';
  if (a >= 1024 ** 3) return s + (a / 1024 ** 3).toFixed(2) + ' GB';
  if (a >= 1024 ** 2) return s + (a / 1024 ** 2).toFixed(1) + ' MB';
  if (a >= 1024) return s + Math.round(a / 1024) + ' KB';
  return s + a + ' B';
}
const count = (n) => Number(n).toLocaleString('en-US');
function when(ms) {
  if (!ms) return '';
  const d = new Date(ms);
  return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) + ', ' + d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
}
function duration(s) {
  if (!isFinite(s) || s < 0) return '-';
  s = Math.round(s);
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`;
  return `${Math.floor(s / 3600)} h ${Math.floor(s / 60) % 60} min`;
}
const baseName = (p) => p.split(/[\\/]/).filter(Boolean).pop() || p;
const parentOf = (p) => p.replace(/[\\/][^\\/]*[\\/]?$/, '');
const stemOf = (p) => baseName(p).replace(/\.[^.]*$/, '');

const I = {
  folder: '<svg class="ico folder" viewBox="0 0 24 24"><path d="M3 7.5A2.5 2.5 0 0 1 5.5 5h3.6l2 2h7.4A2.5 2.5 0 0 1 21 9.5v7a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 16.5z" fill="currentColor" stroke="none"/></svg>',
  file: '<svg class="ico file" viewBox="0 0 24 24"><path d="M14 3H7.5A2.5 2.5 0 0 0 5 5.5v13A2.5 2.5 0 0 0 7.5 21h9a2.5 2.5 0 0 0 2.5-2.5V8z"/><path d="M14 3v5h5"/></svg>',
  up: '<svg class="ico file" viewBox="0 0 24 24"><path d="M12 19V5m0 0-6 6m6-6 6 6"/></svg>',
  open: '<svg viewBox="0 0 24 24"><path d="M3 7.5A2.5 2.5 0 0 1 5.5 5h3.6l2 2h7.4A2.5 2.5 0 0 1 21 9.5v1"/><path d="M3 9v7.5A2.5 2.5 0 0 0 5.5 19h11.3a2 2 0 0 0 1.9-1.4l2.2-6.6H6.6a2 2 0 0 0-1.9 1.4z"/></svg>',
  plus: '<svg viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg>',
  extract: '<svg viewBox="0 0 24 24"><path d="M12 3v12m0 0-4.5-4.5M12 15l4.5-4.5M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/></svg>',
  test: '<svg viewBox="0 0 24 24"><path d="M9 12l2 2 4-4"/><path d="M12 3l7 3v5c0 4.5-3 8.4-7 10-4-1.6-7-5.5-7-10V6z"/></svg>',
  close: '<svg viewBox="0 0 24 24"><path d="M6 6l12 12M18 6 6 18"/></svg>',
  search: '<svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/></svg>',
  check: '<svg viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>',
  stop: '<svg viewBox="0 0 24 24"><rect x="6" y="6" width="12" height="12" rx="2"/></svg>',
  space: '<svg viewBox="0 0 24 24"><path d="M4 7h16M4 12h10M4 17h6"/><path d="M17 14l3 3-3 3"/></svg>',
  cores: '<svg viewBox="0 0 24 24"><rect x="5" y="5" width="14" height="14" rx="2"/><path d="M9 1v4m6-4v4M9 19v4m6-4v4M1 9h4m-4 6h4m14-6h4m-4 6h4"/></svg>',
  shield: '<svg viewBox="0 0 24 24"><path d="M12 3l7 3v5c0 4.5-3 8.4-7 10-4-1.6-7-5.5-7-10V6z"/></svg>',
  file2: '<svg viewBox="0 0 24 24"><path d="M14 3H7.5A2.5 2.5 0 0 0 5 5.5v13A2.5 2.5 0 0 0 7.5 21h9a2.5 2.5 0 0 0 2.5-2.5V8z"/><path d="M14 3v5h5"/></svg>',
};

const S = {
  view: 'home',
  arc: null,
  cwd: '',
  keep: new Set(),
  sort: { key: 'name', dir: 1 },
  filter: '',
  rows: [],
  job: null,
  add: { sources: [], target: '', targetEdited: false, format: 'szip', method: 'lzma2', level: { deflate: 6, zstd: 3, lzma2: 1 }, move: false, counted: null, seq: 0 },
};

function node(name, path) {
  return { name, path, dirs: new Map(), files: [], entry: null, size: 0, packed: 0, count: 0, modified: 0 };
}

function buildTree(entries) {
  const root = node('', '');
  for (const e of entries) {
    const parts = e.name.split('/').filter(Boolean);
    let n = root;
    const upto = e.dir ? parts.length : parts.length - 1;
    for (let i = 0; i < upto; i++) {
      const key = parts[i].toLowerCase();
      let c = n.dirs.get(key);
      if (!c) {
        c = node(parts[i], n.path ? `${n.path}/${parts[i]}` : parts[i]);
        n.dirs.set(key, c);
      }
      n = c;
    }
    if (e.dir) n.entry = e;
    else n.files.push(e);
  }
  (function sum(n) {
    for (const c of n.dirs.values()) {
      sum(c);
      n.size += c.size; n.packed += c.packed; n.count += c.count;
      n.modified = Math.max(n.modified, c.modified);
    }
    for (const f of n.files) {
      n.size += f.size; n.packed += f.packed; n.count += 1;
      n.modified = Math.max(n.modified, f.modified || 0);
    }
    if (n.entry && n.entry.modified) n.modified = Math.max(n.modified, n.entry.modified);
  })(root);
  return root;
}

function findNode(path) {
  let n = S.arc.tree;
  for (const p of path.split('/').filter(Boolean)) {
    n = n.dirs.get(p.toLowerCase());
    if (!n) return S.arc.tree;
  }
  return n;
}

function eachUnder(n, fn) {
  if (n.entry) fn(n.entry);
  for (const f of n.files) fn(f);
  for (const c of n.dirs.values()) eachUnder(c, fn);
}

function keptCounts() {
  const m = new Map();
  for (const name of S.keep) {
    if (name.endsWith('/')) continue;
    const parts = name.split('/').filter(Boolean);
    let p = '';
    m.set('', (m.get('') || 0) + 1);
    for (let i = 0; i < parts.length - 1; i++) {
      p = p ? `${p}/${parts[i]}` : parts[i];
      m.set(p.toLowerCase(), (m.get(p.toLowerCase()) || 0) + 1);
    }
  }
  return m;
}

function folderKeep(n, counts) {
  if (n.count === 0) return n.entry && S.keep.has(n.entry.name) ? 'all' : 'none';
  const k = counts.get(n.path.toLowerCase()) || 0;
  return k === 0 ? 'none' : k === n.count ? 'all' : 'some';
}

function specs() {
  const counts = keptCounts();
  const out = [];
  for (const name of S.keep) {
    if (!name.endsWith('/')) { out.push(name); continue; }
    const n = findNodeExact(name.replace(/\/$/, ''));
    if (n && folderKeep(n, counts) === 'all') out.push(name);
  }
  return out;
}

function findNodeExact(path) {
  let n = S.arc.tree;
  for (const p of path.split('/').filter(Boolean)) {
    n = n.dirs.get(p.toLowerCase());
    if (!n) return null;
  }
  return n;
}

function listRows() {
  const a = S.arc;
  let rows = [];
  const q = S.filter.trim().toLowerCase();
  if (q) {
    (function walk(n) {
      for (const c of n.dirs.values()) {
        if (c.name.toLowerCase().includes(q)) rows.push({ kind: 'folder', node: c, name: c.name, size: c.size, packed: c.packed, modified: c.modified, where: n.path });
        walk(c);
      }
      for (const f of n.files) {
        const name = baseName(f.name);
        if (name.toLowerCase().includes(q)) rows.push({ kind: 'file', entry: f, name, size: f.size, packed: f.packed, modified: f.modified, method: f.method, where: n.path });
      }
    })(a.tree);
  } else {
    const n = findNode(S.cwd);
    for (const c of n.dirs.values()) rows.push({ kind: 'folder', node: c, name: c.name, size: c.size, packed: c.packed, modified: c.modified });
    for (const f of n.files) rows.push({ kind: 'file', entry: f, name: baseName(f.name), size: f.size, packed: f.packed, modified: f.modified, method: f.method });
  }
  const { key, dir } = S.sort;
  const val = (r) => (key === 'name' ? r.name.toLowerCase() : key === 'method' ? r.method || '' : r[key] || 0);
  rows.sort((x, y) => (x.kind !== y.kind ? (x.kind === 'folder' ? -1 : 1) : (val(x) < val(y) ? -1 : val(x) > val(y) ? 1 : 0) * dir));
  if (!q && S.cwd) rows.unshift({ kind: 'up', name: '..' });
  S.rows = rows;
}

function setBar() {
  document.body.classList.toggle('home-view', S.view === 'home');
  const title = $('#barTitle');
  const actions = $('#barActions');
  if (S.view === 'archive') {
    const a = S.arc;
    title.innerHTML = `<span class="name" title="${esc(a.path)}">${esc(a.name)}</span><span class="chip">${bytes(a.size)}</span><span class="chip">${esc(a.format || 'zip')}${a.solid ? ' solid' : ''}</span>${a.zip64 ? '<span class="chip">zip64</span>' : ''}${a.running ? '<span class="chip warn">extraction part way</span>' : ''}`;
    actions.innerHTML = `<button class="btn primary" id="aExtract">${I.extract}Extract</button><button class="btn" id="aTest">${I.test}Test</button><button class="btn ghost" id="aClose" title="Close (Esc)">${I.close}</button>`;
    $('#aExtract').onclick = openExtract;
    $('#aTest').onclick = () => startJob({ kind: 'test', archive: S.arc.path }, `Testing ${S.arc.name}`, '');
    $('#aClose').onclick = goHome;
  } else if (S.view === 'new') {
    title.innerHTML = '<span class="name">New archive</span>';
    actions.innerHTML = `<button class="btn ghost" id="nClose" title="Close (Esc)">${I.close}</button>`;
    $('#nClose').onclick = goHome;
  } else {
    title.innerHTML = '';
  }
}

function setStatus(html) {
  $('#status').innerHTML = html;
}

function render() {
  setBar();
  const v = $('#view');
  if (S.view === 'home') {
    v.innerHTML = `
      <div class="home"><div class="hero">
        <div class="drop">
          <h1>Drop an archive or files here</h1>
          <div class="actions">
            <button class="btn primary big" id="homeOpen">${I.open}Open archive</button>
            <button class="btn big" id="homeNew">${I.plus}New archive</button>
          </div>
        </div>
      </div></div>`;
    $('#homeOpen').onclick = pickArchive;
    $('#homeNew').onclick = () => showAdd([]);
    setStatus(S.update ? `<span class="grow"></span><button class="update" id="update">S-Zip ${esc(S.update)} is out. Get it</button>` : '');
    if (S.update) $('#update').onclick = () => invoke('open_release');
  } else if (S.view === 'archive') {
    renderArchive();
  } else if (S.view === 'new') {
    renderAdd();
  }
}

function crumbs() {
  const parts = S.cwd.split('/').filter(Boolean);
  let html = `<button class="crumb ${parts.length ? '' : 'here'}" data-path="">${esc(S.arc.name)}</button>`;
  let p = '';
  parts.forEach((part, i) => {
    p = p ? `${p}/${part}` : part;
    html += `<span class="crumb-sep">›</span><button class="crumb ${i === parts.length - 1 ? 'here' : ''}" data-path="${esc(p)}">${esc(part)}</button>`;
  });
  return html;
}

function renderArchive() {
  const v = $('#view');
  const head = (key, label, right) => {
    const on = S.sort.key === key;
    return `<div class="${right ? 'right' : ''} ${on ? 'sorted' : ''}" data-sort="${key}">${label}${on ? (S.sort.dir > 0 ? ' ↑' : ' ↓') : ''}</div>`;
  };
  v.innerHTML = `
    <div class="toolbar">
      <div class="crumbs" id="crumbs">${crumbs()}</div>
      <div class="search">${I.search}<input id="filter" placeholder="Search in the archive" value="${esc(S.filter)}" spellcheck="false"></div>
    </div>
    <div class="table">
      <div class="thead">
        <div class="keep-head">Keep</div>
        ${head('name', 'Name')}${head('size', 'Size', true)}${head('packed', 'Packed', true)}${head('modified', 'Modified')}${head('method', 'Method')}
      </div>
      <div class="rows" id="rows"><div id="rowsInner" style="position:relative"></div></div>
    </div>`;
  $('#crumbs').onclick = (e) => {
    const b = e.target.closest('.crumb');
    if (b) cd(b.dataset.path);
  };
  $('.thead').onclick = (e) => {
    const h = e.target.closest('[data-sort]');
    if (!h) return;
    const key = h.dataset.sort;
    S.sort = { key, dir: S.sort.key === key ? -S.sort.dir : key === 'name' || key === 'method' ? 1 : -1 };
    listRows();
    renderArchive();
  };
  const f = $('#filter');
  f.oninput = () => {
    S.filter = f.value;
    listRows();
    drawRows(true);
  };
  const rows = $('#rows');
  let raf = 0;
  rows.onscroll = () => {
    if (!raf) raf = requestAnimationFrame(() => { raf = 0; drawRows(); });
  };
  rows.onclick = (e) => {
    const r = e.target.closest('.row');
    if (!r || e.target.closest('.keep')) return;
    const row = S.rows[Number(r.dataset.i)];
    if (row.kind === 'up') cd(parentPath(S.cwd));
    else if (row.kind === 'folder' && e.target.closest('.name')) {
      S.filter = '';
      cd(row.node.path);
    }
  };
  rows.ondblclick = (e) => {
    const r = e.target.closest('.row');
    if (!r) return;
    const row = S.rows[Number(r.dataset.i)];
    if (row.kind === 'folder') { S.filter = ''; cd(row.node.path); }
  };
  rows.onchange = (e) => {
    const box = e.target.closest('input[type=checkbox]');
    if (!box) return;
    const row = S.rows[Number(box.closest('.row').dataset.i)];
    if (row.kind === 'folder') eachUnder(row.node, (x) => (box.checked ? S.keep.add(x.name) : S.keep.delete(x.name)));
    else if (row.kind === 'file') box.checked ? S.keep.add(row.entry.name) : S.keep.delete(row.entry.name);
    drawRows();
    archiveStatus();
  };
  drawRows(true);
  archiveStatus();
}

const parentPath = (p) => p.split('/').filter(Boolean).slice(0, -1).join('/');

function cd(path) {
  S.cwd = path;
  listRows();
  renderArchive();
}

function drawRows(reset) {
  const box = $('#rows');
  if (!box) return;
  const inner = $('#rowsInner');
  if (reset) box.scrollTop = 0;
  const total = S.rows.length;
  inner.style.height = `${total * ROW}px`;
  if (!total) {
    inner.innerHTML = `<div class="empty">${S.filter ? 'Nothing matches that search.' : 'This folder is empty.'}</div>`;
    return;
  }
  const from = Math.max(0, Math.floor(box.scrollTop / ROW) - 10);
  const to = Math.min(total, Math.ceil((box.scrollTop + box.clientHeight) / ROW) + 10);
  const counts = keptCounts();
  let html = '';
  for (let i = from; i < to; i++) {
    const r = S.rows[i];
    const top = i * ROW;
    if (r.kind === 'up') {
      html += `<div class="row" data-i="${i}" style="top:${top}px"><span></span><span class="name">${I.up}<span>..</span></span><span></span><span></span><span></span><span></span></div>`;
      continue;
    }
    let keep = '';
    if (r.kind === 'folder') {
      const st = folderKeep(r.node, counts);
      keep = `<input type="checkbox" ${st === 'all' ? 'checked' : ''} data-some="${st === 'some'}" title="Keep this folder in the archive">`;
    } else {
      keep = `<input type="checkbox" ${S.keep.has(r.entry.name) ? 'checked' : ''} title="Keep this file in the archive">`;
    }
    const where = r.where !== undefined ? `<span class="where">${esc(r.where || S.arc.name)}</span>` : '';
    html += `<div class="row ${r.kind}" data-i="${i}" style="top:${top}px">
      <label class="keep">${keep}</label>
      <span class="name" title="${esc(r.kind === 'file' ? r.entry.name : r.node.path)}">${r.kind === 'folder' ? I.folder : I.file}<span>${esc(r.name)}</span>${where}</span>
      <span class="num">${bytes(r.size)}</span>
      <span class="num muted">${bytes(r.packed)}</span>
      <span class="muted">${esc(when(r.modified))}</span>
      <span class="muted">${r.kind === 'file' ? esc(r.method) : ''}</span>
    </div>`;
  }
  inner.innerHTML = html;
  for (const b of inner.querySelectorAll('input[data-some="true"]')) b.indeterminate = true;
}

function archiveStatus() {
  const a = S.arc;
  const kept = specs().filter((n) => !n.endsWith('/')).length;
  setStatus(`<span><b>${count(a.files)}</b> files</span><span><b>${bytes(a.unpacked)}</b> extracted</span><span>${bytes(a.size)} packed</span>
    <span class="grow"></span>
    ${a.problems.length ? `<span class="chip warn" title="${esc(a.problems.slice(0, 10).join('\n'))}">${count(a.problems.length)} problem${a.problems.length === 1 ? '' : 's'}</span>` : ''}
    ${kept ? `<span class="kept">${count(kept)} kept in the archive</span><button class="btn ghost" id="clearKeep" style="height:24px;padding:0 8px">Clear</button>` : '<span>Tick files to keep them in the archive when freeing space</span>'}`);
  const c = $('#clearKeep');
  if (c) c.onclick = () => { S.keep.clear(); drawRows(); archiveStatus(); };
}

async function pickArchive() {
  const p = await dialog.open({ multiple: false, directory: false, filters: [{ name: 'Archives', extensions: ['szip', 'zip', '7z', 'rar'] }] });
  if (p) openPath(Array.isArray(p) ? p[0] : p);
}

const PW_NEEDED = /needs a password|password is wrong/i;

function askPassword(name, wrong) {
  return new Promise((resolve) => {
    const html = `<div class="pwbox">
        <header><h2>Password</h2><p class="keepcase">${esc(name)}</p></header>
        <div class="body">${wrong ? '<p class="pwwrong">Wrong password</p>' : ''}<input type="password" id="pwIn" autocomplete="off" spellcheck="false"></div>
        <footer class="center"><button class="btn" id="pwNo">Cancel</button><button class="btn primary" id="pwOk">OK</button></footer>
      </div>`;
    if (S.fromMenu) {
      overlay('');
      $('#view').innerHTML = `<div class="jobpage">${html}</div>`;
    } else {
      overlay(`<div class="dialog small" role="dialog">${html}</div>`);
    }
    const input = $('#pwIn');
    const done = (v) => {
      if (!S.fromMenu) overlay('');
      resolve(v);
    };
    $('#pwOk').onclick = () => input.value && done(input.value);
    $('#pwNo').onclick = () => done(null);
    input.onkeydown = (e) => {
      if (e.key === 'Enter' && input.value) done(input.value);
      if (e.key === 'Escape') done(null);
    };
    invoke('show_window');
    input.focus();
  });
}

async function loadArchive(path) {
  if (S.pwFor !== path) {
    S.pw = null;
    S.pwFor = path;
  }
  let a;
  for (let wrong = false; ; ) {
    try {
      a = await invoke('open_archive', { path, password: S.pw || null });
    } catch (e) {
      if (!PW_NEEDED.test(String(e))) throw e;
      wrong = /wrong/i.test(String(e));
      a = null;
    }
    if (a && !(a.problems || []).some((p) => /needs a password/i.test(p))) break;
    if (a) wrong = !!S.pw;
    const pw = await askPassword(baseName(path), wrong);
    if (pw === null) throw new Error('Cancelled');
    S.pw = pw;
  }  a.tree = buildTree(a.entries);
  S.arc = a;
  S.cwd = '';
  S.keep = new Set();
  S.filter = '';
  return a;
}

async function openPath(path) {
  try {
    await loadArchive(path);
    S.view = 'archive';
    listRows();
    render();
  } catch (e) {
    if (!/Cancelled/.test(String(e))) message('Cannot open', String(e));
  }
}

function askKeep(onGo, onCancel, full) {
  const K = { q: '', open: new Set(['']) };
  const LIMIT = 3000;
  function rows() {
    const out = [];
    const q = K.q.toLowerCase();
    if (q) {
      eachUnder(S.arc.tree, (e) => { if (!e.dir && e.name.toLowerCase().includes(q) && out.length < LIMIT) out.push({ file: e, depth: 0, label: e.name }); });
      return out;
    }
    (function walk(n, depth) {
      const dirs = [...n.dirs.values()].sort((x, y) => x.name.localeCompare(y.name));
      for (const d of dirs) {
        if (out.length >= LIMIT) return;
        out.push({ dir: d, depth });
        if (K.open.has(d.path)) walk(d, depth + 1);
      }
      for (const f of [...n.files].sort((x, y) => x.name.localeCompare(y.name))) {
        if (out.length >= LIMIT) return;
        out.push({ file: f, depth, label: baseName(f.name) });
      }
    })(S.arc.tree, 0);
    return out;
  }
  function paint() {
    const counts = keptCounts();
    const list = rows();
    const n = specs().filter((x) => !x.endsWith('/')).length;
    $('#kList').innerHTML = list.map((r, i) => {
      const pad = `style="padding-left:${16 + r.depth * 18}px"`;
      if (r.dir) {
        const k = folderKeep(r.dir, counts);
        return `<div class="krow" data-i="${i}" ${pad}><input type="checkbox" ${k === 'all' ? 'checked' : ''} data-some="${k === 'some'}"><span class="caret">${K.open.has(r.dir.path) ? '&#9662;' : '&#9656;'}</span><span class="kname keepcase">${esc(r.dir.name)}</span><span class="ksize tabular">${bytes(r.dir.size)}</span></div>`;
      }
      return `<div class="krow" data-i="${i}" ${pad}><input type="checkbox" ${S.keep.has(r.file.name) ? 'checked' : ''}><span class="caret"></span><span class="kname keepcase">${esc(r.label)}</span><span class="ksize tabular">${bytes(r.file.size)}</span></div>`;
    }).join('');
    for (const b of document.querySelectorAll('#kList input[data-some="true"]')) b.indeterminate = true;
    for (const el of document.querySelectorAll('#kList .krow')) {
      const r = list[Number(el.dataset.i)];
      el.querySelector('input').onclick = (e) => {
        e.stopPropagation();
        const on = e.target.checked;
        if (r.dir) eachUnder(r.dir, (x) => (on ? S.keep.add(x.name) : S.keep.delete(x.name)));
        else on ? S.keep.add(r.file.name) : S.keep.delete(r.file.name);
        paint();
      };
      el.onclick = () => {
        if (r.dir) { K.open.has(r.dir.path) ? K.open.delete(r.dir.path) : K.open.add(r.dir.path); paint(); }
        else el.querySelector('input').click();
      };
    }
    const go = $('#kGo');
    go.textContent = n ? `Keep ${count(n)}` : 'Skip';
    go.className = `btn ${n ? 'primary' : ''}`;
  }
  const html = `<div class="keep">
      <header><h2>Keep in the archive?</h2><p>Ticked files will not be deleted after extraction, they will remain in the archive</p></header>
      <div class="kbar"><input type="text" id="kSearch" placeholder="Search" spellcheck="false"></div>
      <div class="klist" id="kList"></div>
      <footer><button class="btn" id="kCancel">Cancel</button><button class="btn" id="kGo">Skip</button></footer>
    </div>`;
  if (full) { overlay(''); $('#view').innerHTML = `<div class="jobpage">${html}</div>`; }
  else overlay(`<div class="dialog" role="dialog">${html}</div>`);
  const s = $('#kSearch');
  s.oninput = () => { K.q = s.value.trim(); paint(); };
  $('#kCancel').onclick = () => (full ? invoke('close_window') : (overlay(''), onCancel && onCancel()));
  $('#kGo').onclick = () => onGo(specs());
  paint();
}

async function runFromMenu(st) {
  const r = st.run;
  S.fromMenu = r !== 'move';
  document.body.classList.toggle('menu', S.fromMenu);
  if (/-each$/.test(r)) return runEach(r.replace(/-each$/, ''), st.add && st.add.length ? st.add : [st.open]);
  if (r === 'add') {
    const target = st.open;
    const szip = /\.szip$/i.test(target);
    S.add.format = szip ? 'szip' : 'zip';
    S.add.method = szip ? 'lzma2' : 'deflate';
    return startJob({ kind: 'pack', archive: target, sources: st.add, method: S.add.method, level: S.add.level[S.add.method], moveFiles: false }, `Creating ${baseName(target)}`, '');
  }
  if (r === 'move') {
    S.add.format = 'zip';
    S.add.method = 'deflate';
    S.add.move = true;
    S.add.target = st.open;
    return showAdd(st.add, true);
  }
  let a;
  try {
    a = await loadArchive(st.open);
  } catch (e) {
    if (/Cancelled/.test(String(e))) return invoke('close_window');
    return menuFail('Cannot open', String(e));
  }
  if (r === 'x') return startJob({ kind: 'extract', archive: a.path, out: a.defaultOut }, `Extracting ${a.name}`, a.defaultOut);
  if (r === 'test') return startJob({ kind: 'test', archive: a.path }, `Testing ${a.name}`, a.name);
  if (r === 'plan') { $('#view').innerHTML = ''; return openExtract(); }
  if (a.inPlace === false) return startJob({ kind: 'extract', archive: a.path, out: a.defaultOut }, `Extracting ${a.name}`, a.defaultOut);
  const go = async (keep) => {
    try {
      const p = await invoke('plan_extract', { archive: a.path, out: a.defaultOut, keep, password: S.pw || null });
      if (!p.ready) return menuFail('Cannot start', p.problems.length ? p.problems.slice(0, 8).join('\n') : `Needs ${bytes(p.need)} free, ${bytes(p.free)} is free.`);
    } catch (e) {
      return menuFail('Cannot start', String(e));
    }
    startJob({ kind: 'inplace', archive: a.path, out: a.defaultOut, keep }, `Extracting ${a.name}`, a.defaultOut);
  };
  if (a.format === 'RAR') return go([]);
  askKeep(go, null, true);
}

function runEach(mode, paths) {
  S.batch = { mode, paths, i: 0, results: [], started: performance.now(), stopped: false, note: '' };
  return nextInBatch();
}

async function nextInBatch() {
  const B = S.batch;
  while (!B.stopped && B.i < B.paths.length) {
    const path = B.paths[B.i];
    const skip = (state, message) => {
      B.results.push({ name: baseName(path), state, message });
      B.i++;
    };
    let a;
    try {
      a = await loadArchive(path);
    } catch (e) {
      if (/Cancelled/.test(String(e))) skip('skipped', 'no password was given.');
      else skip('failed', String(e).replace(/^Error:\s*/, ''));
      continue;
    }
    B.note = '';
    if (B.mode === 'test') return startJob({ kind: 'test', archive: a.path }, `Testing ${a.name}`, a.name);
    if (B.mode === 'x' || a.inPlace === false) {
      if (B.mode !== 'x') B.note = `The archive stays: ${a.whyNotInPlace || 'it cannot shrink as it goes'}.`;
      return startJob({ kind: 'extract', archive: a.path, out: a.defaultOut }, `Extracting ${a.name}`, a.defaultOut);
    }
    let p;
    try {
      p = await invoke('plan_extract', { archive: a.path, out: a.defaultOut, keep: [], password: S.pw || null });
    } catch (e) {
      skip('failed', String(e).replace(/^Error:\s*/, ''));
      continue;
    }
    if (!p.ready) {
      skip('skipped', p.problems.length ? p.problems.slice(0, 3).join(' ') : `it needs ${bytes(p.need)} free and ${bytes(p.free)} is free.`);
      continue;
    }
    return startJob({ kind: 'inplace', archive: a.path, out: a.defaultOut, keep: [] }, `Extracting ${a.name}`, a.defaultOut);
  }
  batchSummary();
}

function batchStep(j) {
  const B = S.batch;
  clearInterval(j.tick);
  const msg = String(j.message || '').replace(/\s*\n\s*/g, ' ').trim();
  B.results.push({ name: baseName(j.req.archive), state: j.state, message: [msg, j.state === 'done' ? B.note : ''].filter(Boolean).join(' ') });
  B.i++;
  if (j.state === 'stopped') B.stopped = true;
  S.job = null;
  nextInBatch();
}

function batchSummary() {
  const B = S.batch;
  S.batch = null;
  for (let k = B.results.length; k < B.paths.length; k++) B.results.push({ name: baseName(B.paths[k]), state: 'skipped', message: 'stopped before it.' });
  const n = B.results.length;
  const ok = B.results.filter((r) => r.state === 'done').length;
  const word = { done: 'Done', stopped: 'Stopped', skipped: 'Not started', failed: 'Failed' };
  const message = B.results.map((r) => `${r.name}\n${word[r.state] || 'Failed'}: ${r.message || ''}`.trim()).join('\n\n');
  const state = B.stopped ? 'stopped' : ok === n ? 'done' : 'failed';
  S.job = { id: 0, req: { kind: B.mode === 'test' ? 'test' : 'extract' }, title: `${B.mode === 'test' ? 'Testing' : 'Extracting'} ${count(n)} archives`, sub: '', after: {}, started: B.started, state, head: B.stopped ? 'Stopped' : ok === n ? 'Done' : `${count(ok)} of ${count(n)} done`, message, raw: true };
  drawJob();
}

function plainText(s) {
  return String(s).replace(/\.(\s+)/g, (m, sp) => (sp.includes('\n') ? sp : '\n')).replace(/\.\s*$/, '');
}

function menuFail(title, text) {
  overlay('');
  $('#view').innerHTML = `<div class="jobpage"><header><h2>${esc(title)}</h2></header><div class="body"><div class="result"><div class="mark no">${I.close}</div><pre>${esc(text)}</pre></div></div><footer><button class="btn primary" id="mfOk">Close</button></footer></div>`;
  $('#mfOk').onclick = () => invoke('close_window');
}

function goHome() {
  S.view = 'home';
  S.arc = null;
  render();
}

function overlay(html) {
  const o = $('#overlay');
  o.innerHTML = html;
  o.hidden = !html;
  return o;
}

function message(title, text) {
  overlay(`<div class="dialog" role="dialog"><header><h2>${esc(title)}</h2></header><div class="body"><div class="result"><div class="mark no">${I.close}</div><pre>${esc(text)}</pre></div></div><footer><button class="btn primary" id="mOk">OK</button></footer></div>`);
  $('#mOk').onclick = () => overlay('');
  $('#mOk').focus();
}

function openExtract(mode = null) {
  const a = S.arc;
  const D = { out: a.defaultOut, mode, plan: null, error: null, busy: true, seq: 0 };
  const plainOk = () => D.plan && D.plan.problems.length === 0 && !D.plan.running && D.plan.free >= a.unpacked + MARGIN;
  const freeOk = () => D.plan && D.plan.ready;

  async function refresh() {
    const seq = ++D.seq;
    D.busy = true;
    draw();
    try {
      const plan = await invoke('plan_extract', { archive: a.path, out: D.out, keep: specs(), password: S.pw || null });
      if (seq !== D.seq) return;
      D.plan = plan;
      D.error = null;
      if (!D.mode) D.mode = a.inPlace === false ? 'extract' : plan.running ? 'inplace' : plainOk() ? 'extract' : 'inplace';
    } catch (e) {
      if (seq !== D.seq) return;
      D.plan = null;
      D.error = String(e);
    }
    D.busy = false;
    draw();
  }

  function draw() {
    const p = D.plan;
    const kept = specs().filter((n) => !n.endsWith('/')).length;
    const badge = (ok) => (D.busy || !p ? '<span class="badge wait">checking</span>' : ok ? `<span class="badge ok">${I.check}fits</span>` : '<span class="badge no">does not fit</span>');
    const freeMode = D.mode === 'inplace';
    const ready = freeMode ? freeOk() : plainOk();
    overlay(`<div class="dialog" role="dialog" aria-labelledby="xTitle">
      <header><h2 id="xTitle">Extract ${esc(a.name)}</h2><p>${count(a.files)} files, ${bytes(a.unpacked)}</p></header>
      <div class="body">
        <div>
          <div class="label">Into</div>
          <div class="field"><input type="text" id="xOut" value="${esc(D.out)}" spellcheck="false"><button class="btn" id="xBrowse">${I.open}Browse</button></div>
        </div>
        ${p && p.running ? `<div class="notice">An extraction into this folder stopped part way (${count(p.running.done)} of ${count(p.running.total)} entries out). Extract to carry on where it stopped.</div>` : ''}
        <div class="modes">
          <label class="mode ${D.mode === 'extract' ? 'on' : ''}" ${p && p.running ? 'hidden' : ''}>
            <input type="radio" name="xMode" value="extract" ${D.mode === 'extract' ? 'checked' : ''}>
            <div><b>Extract and keep the archive</b><span>A normal extraction. Needs room for everything at once.</span></div>
            <div class="need">${p ? `needs ${bytes(a.unpacked)}` : ''}<br>${badge(plainOk())}</div>
          </label>
          <label class="mode ${freeMode ? 'on' : ''} ${a.inPlace === false ? 'off' : ''}">
            <input type="radio" name="xMode" value="inplace" ${freeMode ? 'checked' : ''} ${a.inPlace === false ? 'disabled' : ''}>
            <div><b>Extract and free space as it goes</b><span>${a.inPlace === false ? esc(`Not for this archive: ${a.whyNotInPlace || 'it cannot shrink as it goes'}.`) :`The archive is deleted bit by bit as files come out${kept ? `; it keeps the ${count(kept)} ticked file${kept === 1 ? '' : 's'}` : ''}. Stop any time; nothing is lost.`}</span></div>
            <div class="need">${p ? `needs ${bytes(p.need)} at peak` : ''}<br>${badge(freeOk())}</div>
          </label>
        </div>
        ${p ? `<div class="planbox">
            <div><small>Free now</small><b>${bytes(p.free)}</b></div>
            <div><small>${freeMode ? 'Needed at peak' : 'Needed'}</small><b>${bytes(freeMode ? p.need : a.unpacked)}</b></div>
            <div><small>Free when done</small><b>${bytes(freeMode ? p.freeAfter : p.free - a.unpacked)}</b></div>
          </div>` : ''}
        ${p && !plainOk() && !p.running && p.problems.length === 0 && D.mode === 'inplace' ? '<div class="notice info">There is not room to keep the archive and its files at once. Freeing space as it goes makes it fit.</div>' : ''}
        ${p && p.problems.length ? `<ul class="problems">${p.problems.slice(0, 12).map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}
        ${D.error ? `<ul class="problems"><li>${esc(D.error)}</li></ul>` : ''}
      </div>
      <footer>
        <button class="btn" id="xCancel">Cancel</button>
        <button class="btn ${freeMode ? 'danger' : 'primary'}" id="xGo" ${ready && !D.busy ? '' : 'disabled'}>${I.extract}${freeMode ? (p && p.running ? 'Carry on' : 'Extract and delete the archive') : 'Extract'}</button>
      </footer>
    </div>`);
    const out = $('#xOut');
    let t = 0;
    out.oninput = () => {
      D.out = out.value;
      clearTimeout(t);
      t = setTimeout(refresh, 350);
    };
    for (const r of document.querySelectorAll('input[name=xMode]')) r.onchange = () => { D.mode = r.value; draw(); };
    $('#xBrowse').onclick = async () => {
      const dir = await dialog.open({ directory: true, multiple: false, defaultPath: parentOf(a.path) });
      if (dir) {
        D.out = `${Array.isArray(dir) ? dir[0] : dir}\\${stemOf(a.name)}`;
        refresh();
      }
    };
    $('#xCancel').onclick = () => (S.fromMenu ? invoke('close_window') : overlay(''));
    $('#xGo').onclick = () => {
      if (freeMode) {
        const run = (keep) => {
          startJob({ kind: 'inplace', archive: a.path, out: D.out, keep }, `Extracting ${a.name}`, `Into ${D.out}, freeing space as it goes`, { reopen: a.path });
        };
        if (p && p.running) run(specs());
        else askKeep(run, draw);
      } else {
        startJob({ kind: 'extract', archive: a.path, out: D.out }, `Extracting ${a.name}`, `Into ${D.out}`);
      }
    };
  }
  refresh();
}

async function startJob(req, title, sub, after = {}) {
  try {
    if (req.kind !== 'pack') req.password = S.pw || null;
    const id = await invoke('start_job', { req });
    S.job = { id, req, title, sub, after, state: 'running', started: S.batch ? S.batch.started : performance.now(), last: null, rate: 0, p: null };
    drawJob();
  } catch (e) {
    if (S.batch) {
      S.batch.results.push({ name: baseName(req.archive), state: 'failed', message: String(e).replace(/^Error:\s*/, '') });
      S.batch.i++;
      return nextInBatch();
    }
    message('Cannot start', String(e));
  }
}

function onJob(p) {
  const j = S.job;
  if (!j || p.id !== j.id) return;
  if (p.state === 'running') {
    const now = performance.now();
    const w = j.window || (j.window = []);
    if (w.length && p.doneBytes < w[w.length - 1].b) w.length = 0;
    w.push({ t: now, b: p.doneBytes });
    while (w.length > 2 && now - w[1].t > 30000) w.shift();
    const dt = (now - w[0].t) / 1000;
    if (dt >= 2) j.rate = (p.doneBytes - w[0].b) / dt;
    j.p = p;
    updateJob();
  } else {
    j.state = p.state;
    j.message = p.message;
    j.output = p.output;
    if (S.batch && !j.closeAfter) return batchStep(j);
    drawJob();
  }
}

function jobHtml(j) {
  const pack = j.req.kind === 'pack';
  const cell = (label, id) => `<div><small>${label}</small><b class="tabular" id="${id}">-</b></div>`;
  return `<div class="job compact">
      <div class="job-grid">
        ${cell('Elapsed', 'jElapsed')}${cell('Total size', 'jTotal')}
        ${cell('Remaining', 'jLeft')}${cell('Speed', 'jSpeed')}
        ${cell('Files', 'jFiles')}${cell('Processed', 'jDone')}
        <div id="jPartsRow" hidden><small>Archives</small><b class="tabular" id="jParts">-</b></div>
        ${pack ? `${cell('Compressed', 'jPacked')}${cell('Ratio', 'jRatio')}` : ''}
      </div>
      <div class="current keepcase" id="jName" title="${esc(j.sub)}">${esc(j.sub)}</div>
      <div class="meter busy" id="jMeter"><i id="jBar"></i></div>
    </div>
    <footer class="center"><button class="btn" id="jStop">Cancel</button></footer>`;
}

function drawJob() {
  const j = S.job;
  if (!j) return;
  const full = S.fromMenu;
  if (j.state === 'running') {
    const html = jobHtml(j);
    if (full) {
      overlay('');
      $('#view').innerHTML = `<div class="jobpage">${html}</div>`;
    } else {
      overlay(`<div class="dialog small" role="dialog">${html}</div>`);
    }
    $('#jStop').onclick = () => {
      invoke('stop_job', { id: j.id });
      $('#jStop').disabled = true;
      $('#jStop').textContent = 'Stopping';
    };
      if (!j.tick) j.tick = setInterval(updateJob, 500);
    updateJob();
    return;
  }
  clearInterval(j.tick);
  if (j.closeAfter) return invoke('close_window');
  invoke('set_title', { title: 'S-ZIP' });
  const mark = j.state === 'done' ? `<div class="mark ok">${I.check}</div>` : j.state === 'stopped' ? `<div class="mark stop">${I.stop}</div>` : `<div class="mark no">${I.close}</div>`;
  const head = j.head || (j.state === 'done' ? 'Done' : j.state === 'stopped' ? 'Stopped' : 'Failed');
  const secs = (performance.now() - j.started) / 1000;
  const html = `<header><h2>${esc(j.title)}</h2><p>${head} in ${duration(secs)}</p></header>
    ${j.message ? `<div class="body"><div class="result">${mark}<pre>${esc(j.raw ? j.message : plainText(j.message))}</pre></div></div>` : ''}
    <footer>
      ${j.req.kind === 'pack' && j.state === 'done' && !full ? `<button class="btn" id="jOpenNew">${I.open}Open the archive</button>` : ''}
      <button class="btn primary" id="jOk">${full ? 'Close' : 'Done'}</button></footer>`;
  if (full) {
    overlay('');
    $('#view').innerHTML = `<div class="jobpage outcome">${html}</div>`;
  } else {
    overlay(`<div class="dialog outcome" role="dialog">${html}</div>`);
  }
  if ($('#jOpenNew')) $('#jOpenNew').onclick = () => { overlay(''); S.job = null; openPath(j.output); };
  $('#jOk').onclick = () => {
    if (full) return invoke('close_window');
    overlay('');
    S.job = null;
    if (j.after.reopen) {
      invoke('open_archive', { path: j.after.reopen }).then(() => openPath(j.after.reopen)).catch(() => goHome());
    } else if (j.req.kind === 'pack' && j.state === 'done') {
      goHome();
    }
  };
  $('#jOk').focus();
}

function askClose() {
  const j = S.job;
  const foot = $('#jStop') && $('#jStop').parentElement;
  if (!j || j.state !== 'running' || !foot) return;
  foot.innerHTML = `<span class="closeask">Still working. Stop now? What is done is kept and the next run carries on.</span><button class="btn" id="jKeep">Keep going</button><button class="btn primary" id="jQuit">Stop and close</button>`;
  $('#jKeep').onclick = () => {
    foot.innerHTML = '<button class="btn" id="jStop">Cancel</button>';
    $('#jStop').onclick = () => { invoke('stop_job', { id: j.id }); $('#jStop').disabled = true; $('#jStop').textContent = 'Stopping'; };
  };
  $('#jQuit').onclick = () => {
    j.closeAfter = true;
    invoke('stop_job', { id: j.id });
    $('#jQuit').disabled = true;
    $('#jQuit').textContent = 'Stopping';
    $('#jKeep').disabled = true;
  };
  $('#jKeep').focus();
}

function clock(s) {
  s = Math.max(0, Math.round(s));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`;
}

function updateJob() {
  const j = S.job;
  if (!j || j.state !== 'running' || !$('#jBar')) return;
  const p = j.p || { doneBytes: 0, totalBytes: 0, doneFiles: 0, totalFiles: 0, packed: 0, name: '' };
  const set = (id, v) => { const el = $(`#${id}`); if (el) el.textContent = v; };
  const elapsed = (performance.now() - j.started) / 1000;
  set('jElapsed', clock(elapsed));
  const pct = p.totalBytes > 0 ? Math.min(100, (p.doneBytes / p.totalBytes) * 100) : 0;
  if (p.totalBytes > 0) {
    $('#jMeter').classList.remove('busy');
    $('#jBar').style.width = `${pct.toFixed(1)}%`;
    set('jTotal', bytes(p.totalBytes));
    set('jLeft', j.rate > 0 ? clock((p.totalBytes - p.doneBytes) / j.rate) : '-');
  }
  set('jPct', `${Math.floor(pct)}%`);
  set('jDone', bytes(p.doneBytes));
  set('jSpeed', j.rate > 0 ? `${bytes(j.rate)}/s` : '-');
  set('jFiles', p.totalFiles ? `${count(p.doneFiles)} / ${count(p.totalFiles)}` : '-');
  if (p.totalParts > 1 && $('#jPartsRow')) {
    $('#jPartsRow').hidden = false;
    set('jParts', `${count(Math.min(p.doneParts, p.totalParts))} / ${count(p.totalParts)}`);
  }
  if (S.batch && $('#jPartsRow')) {
    $('#jPartsRow').hidden = false;
    set('jParts', `${count(S.batch.i + 1)} / ${count(S.batch.paths.length)}`);
  }
  if (j.req.kind === 'pack') {
    set('jPacked', bytes(p.packed || 0));
    set('jRatio', p.doneBytes > 0 && p.packed ? `${Math.round((p.packed / p.doneBytes) * 100)}%` : '-');
  }
  if (p.name) set('jName', p.name);
  const t = `${Math.floor(pct)}% ${j.title}`;
  if (t !== j.lastTitle) { j.lastTitle = t; invoke('set_title', { title: t.toUpperCase() }); }
}

async function showAdd(sources, keepTarget = false) {
  S.view = 'new';
  const A = S.add;
  A.sources = [...new Set(sources)];
  A.targetEdited = keepTarget && Boolean(A.target);
  A.counted = null;
  await refreshAdd();
}

async function refreshAdd() {
  const A = S.add;
  const seq = ++A.seq;
  if (!A.targetEdited) A.target = A.sources.length ? (await invoke('suggest_archive', { sources: A.sources, ext: A.format })) || '' : '';
  A.counted = null;
  render();
  if (A.sources.length) {
    try {
      const c = await invoke('count_sources', { sources: A.sources });
      if (seq === A.seq) { A.counted = c; render(); }
    } catch (e) {
      if (seq === A.seq) { A.counted = { error: String(e) }; render(); }
    }
  }
}

function renderAdd() {
  const A = S.add;
  const v = $('#view');
  const lvl = A.method === 'zstd' ? { min: 1, max: 19 } : { min: 1, max: 9 };
  const szip = A.format === 'szip';
  const methods = szip
    ? [['lzma2', 'LZMA2', 'Smallest'], ['store', 'Store', 'No compression: fastest']]
    : [['deflate', 'Deflate', 'Opens everywhere'], ['zstd', 'Zstd', 'Smaller and faster'], ['store', 'Store', 'No compression: fastest']];
  const c = A.counted;
  v.innerHTML = `<div class="page"><div class="form">
    <h2>New archive</h2>
    <div class="card">
      <h3>What goes in</h3>
      ${A.sources.length ? `<div class="sources">${A.sources.map((s, i) => `<div class="source">${I.file2}<span title="${esc(s)}">${esc(s)}</span><button class="x" data-i="${i}" title="Remove">${I.close}</button></div>`).join('')}</div>` : '<div class="sources-empty">Drop files and folders here, or add them below</div>'}
      <div class="row-actions">
        <button class="btn" id="addFiles">${I.plus}Add files</button>
        <button class="btn" id="addFolder">${I.open}Add folder</button>
        <span class="grow"></span>
        <span class="summary">${c ? (c.error ? `<span class="badge no">${esc(c.error)}</span>` : `<span><b>${count(c.files)}</b> files</span><span><b>${bytes(c.bytes)}</b></span><span>${bytes(c.free)} free on this drive</span>`) : A.sources.length ? '<span class="badge wait">counting</span>' : ''}</span>
      </div>
    </div>
    <div class="card">
      <h3>Kind of archive</h3>
      <div class="segmented">
        <button class="option fmt ${szip ? 'on' : ''}" data-f="szip"><b>.szip</b><span>Smallest, extracts in place</span></button>
        <button class="option fmt ${szip ? '' : 'on'}" data-f="zip"><b>.zip</b><span>For anyone: opens in Windows itself, no tools needed</span></button>
      </div>
    </div>
    <div class="card">
      <h3>Save as</h3>
      <div class="field"><input type="text" id="addTarget" value="${esc(A.target)}" placeholder="C:\\path\\to\\archive.${A.format}" spellcheck="false"><button class="btn" id="addBrowse">${I.open}Browse</button></div>
    </div>
    <div class="card">
      <h3>Compression</h3>
      <div class="segmented">
        ${methods.map(([m, n, d]) => `<button class="option meth ${A.method === m ? 'on' : ''}" data-m="${m}"><b>${n}</b><span>${d}</span></button>`).join('')}
      </div>
      ${A.method === 'store' ? '' : `<div class="level"><span>Faster</span><input type="range" id="addLevel" min="${lvl.min}" max="${lvl.max}" value="${A.level[A.method]}"><span>Smaller, level <b id="addLevelN">${A.level[A.method]}</b></span></div>`}
    </div>
    <div class="card">
      <label class="toggle ${szip ? 'off' : ''}"><input type="checkbox" id="addMove" ${A.move && !szip ? 'checked' : ''} ${szip ? 'disabled' : ''}><div><b>Delete the files once they are safely in the archive</b><span></span></div></label>
    </div>
    <div class="form-end">
      <span class="note">${A.move ? 'The originals will be deleted.' : 'The originals stay where they are.'}</span>
      <button class="btn" id="addCancel">Cancel</button>
      <button class="btn big ${A.move ? 'danger' : 'primary'}" id="addGo" ${A.sources.length && A.target ? '' : 'disabled'}>${I.plus}${A.move ? 'Create and delete the originals' : 'Create archive'}</button>
    </div>
  </div></div>`;
  for (const x of v.querySelectorAll('.source .x')) x.onclick = () => { A.sources.splice(Number(x.dataset.i), 1); refreshAdd(); };
  $('#addFiles').onclick = async () => {
    const p = await dialog.open({ multiple: true, directory: false });
    if (p) { A.sources = [...new Set([...A.sources, ...(Array.isArray(p) ? p : [p])])]; refreshAdd(); }
  };
  $('#addFolder').onclick = async () => {
    const p = await dialog.open({ multiple: true, directory: true });
    if (p) { A.sources = [...new Set([...A.sources, ...(Array.isArray(p) ? p : [p])])]; refreshAdd(); }
  };
  const t = $('#addTarget');
  t.oninput = () => { A.target = t.value; A.targetEdited = true; $('#addGo').disabled = !(A.sources.length && A.target); };
  $('#addBrowse').onclick = async () => {
    const p = await dialog.save({ defaultPath: A.target || undefined, filters: [szip ? { name: 'S-Zip archive', extensions: ['szip'] } : { name: 'Zip archive', extensions: ['zip'] }] });
    if (p) { A.target = new RegExp(`\\.${A.format}$`, 'i').test(p) ? p : `${p}.${A.format}`; A.targetEdited = true; render(); }
  };
  for (const o of v.querySelectorAll('.option.meth')) o.onclick = () => { A.method = o.dataset.m; render(); };
  for (const o of v.querySelectorAll('.option.fmt')) o.onclick = () => {
    if (A.format === o.dataset.f) return;
    A.format = o.dataset.f;
    A.method = A.format === 'szip' ? 'lzma2' : 'deflate';
    if (A.format === 'szip') A.move = false;
    if (A.target) A.target = A.target.replace(/\.(szip|zip|7z)$/i, '') + `.${A.format}`;
    render();
  };
  const l = $('#addLevel');
  if (l) l.oninput = () => { A.level[A.method] = Number(l.value); $('#addLevelN').textContent = l.value; };
  $('#addMove').onchange = (e) => { A.move = e.target.checked && !szip; render(); };
  $('#addCancel').onclick = goHome;
  $('#addGo').onclick = () => {
    const level = A.method === 'store' ? null : A.level[A.method];
    startJob({ kind: 'pack', archive: A.target, sources: A.sources, method: A.method, level, moveFiles: A.move }, `Creating ${baseName(A.target)}`, A.move ? 'EACH FILE IS DELETED ONCE IT IS SAFELY IN THE ARCHIVE' : '');
  };
  setStatus(`<span>${A.sources.length ? `${count(A.sources.length)} item${A.sources.length === 1 ? '' : 's'} picked` : 'Nothing picked yet'}</span>`);
}

function wireDrops() {
  const hint = $('#dropHint');
  listen('tauri://drag-enter', (e) => {
    const paths = (e.payload && e.payload.paths) || [];
    $('#dropText').textContent = paths.length === 1 && ARCHIVE.test(paths[0]) && S.view !== 'new' ? 'Drop to open this archive' : 'Drop to add to a new archive';
    hint.hidden = false;
  });
  listen('tauri://drag-leave', () => { hint.hidden = true; });
  listen('tauri://drag-drop', (e) => {
    hint.hidden = true;
    if (S.job && S.job.state === 'running') return;
    const paths = (e.payload && e.payload.paths) || [];
    if (!paths.length) return;
    overlay('');
    if (paths.length === 1 && ARCHIVE.test(paths[0]) && S.view !== 'new') openPath(paths[0]);
    else showAdd([...(S.view === 'new' ? S.add.sources : []), ...paths]);
  });
}

document.addEventListener('keydown', (e) => {
  const typing = e.target.closest && e.target.closest('input, textarea');
  if (e.key === 'Escape') {
    const o = $('#overlay');
    if (!o.hidden && !(S.job && S.job.state === 'running')) { overlay(''); S.job = null; return; }
    if (o.hidden && S.view !== 'home') goHome();
  } else if (e.key === 'Backspace' && !typing && S.view === 'archive' && S.cwd && $('#overlay').hidden) {
    cd(parentPath(S.cwd));
  } else if (e.ctrlKey && e.key.toLowerCase() === 'o') {
    e.preventDefault();
    pickArchive();
  } else if (e.ctrlKey && e.key.toLowerCase() === 'n') {
    e.preventDefault();
    showAdd([]);
  }
});

$('#brand').onclick = () => { if (!(S.job && S.job.state === 'running')) { overlay(''); goHome(); } };
window.addEventListener('resize', () => drawRows());

function fitMenu() {
  if (!S.fromMenu) return;
  const el = $('#view .jobpage');
  if (el) invoke('fit_window', { height: Math.ceil(el.getBoundingClientRect().height) });
}
const fitWatch = new ResizeObserver(() => fitMenu());
new MutationObserver(() => {
  fitWatch.disconnect();
  const el = $('#view .jobpage');
  if (el) fitWatch.observe(el);
}).observe($('#view'), { childList: true });

(async () => {
  listen('job', (e) => onJob(e.payload));
  T.window.getCurrentWindow().onCloseRequested((e) => {
    if (S.job && S.job.state === 'running' && !S.job.closeAfter) {
      e.preventDefault();
      askClose();
    }
  });
  wireDrops();
  render();
  invoke('check_update').then((v) => {
    if (!v) return;
    S.update = v;
    if (S.view === 'home') render();
  }).catch(() => {});
  try {
    const st = await invoke('startup');
    if (st.run) {
      try {
        await runFromMenu(st);
      } finally {
        invoke('show_window');
      }
    }
    else if (st.open) await openPath(st.open);
    else if (st.add && st.add.length) await showAdd(st.add);
  } catch (e) {
    message('Cannot start', String(e));
  }
})();
