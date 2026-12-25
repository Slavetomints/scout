// The window: what's asked of scout, and what's drawn from the answers.
const KEY = location.hash.slice(1) || sessionStorage.getItem('key') || ''
try { sessionStorage.setItem('key', KEY); history.replaceState({ view: 'home' }, '', '/') } catch {}

async function api(name, body, raw) {
  const post = body !== undefined && !(body instanceof URLSearchParams)
  let r
  try { r = await fetch('/api/' + name + (body instanceof URLSearchParams ? '?' + body : ''), { method: post || raw ? 'POST' : 'GET', headers: { 'X-Scout-Key': KEY }, body: raw || (post ? JSON.stringify(body) : undefined) }) }
  catch { say("scout isn't running anymore. Your case is saved."); throw new Error('gone') }
  const out = await r.json()
  if (!r.ok) { say(out.error || "that didn't work"); throw new Error(out.error) }
  return out
}
const params = o => new URLSearchParams(o)
let hush
function say(text) { $('toast').textContent = text; $('toast').hidden = false; clearTimeout(hush); hush = setTimeout(() => { $('toast').hidden = true }, 4500) }
const quiet = p => p.catch(() => {})
const act = (text, fn, cls) => { const b = el('button', cls, text); b.type = 'button'; b.onclick = fn; return b }
const copy = text => quiet(api('copy', { text }).then(() => say('Copied.')))
const part = (name, more) => { const s = el('section'), h = el('h2', 'sec', name); if (more) h.append(el('span', '', more)); s.append(h); return s }
const cell = (t, b) => { const c = el('div', 'cell'); c.append(icon(t), b); return c }
const bare = id => id.slice(id.indexOf(':') + 1)

// ---- where we are ----
const VIEWS = ['case', 'dash', 'graph', 'when']
let state = { things: [], explain: true }, current = null, view = 'dash', shownAt = '', filter = '', marked = new Set(), drawnTrail = '', drawnPage = ''

async function refresh() {
  state = await api('state')
  $('casename').textContent = state.title; $('casename').title = state.case
  if (document.activeElement !== $('mode')) $('mode').value = state.mode
  aiButton()
  if (state.problem && !refresh.told) { refresh.told = true; say(state.problem) }
  drawTrail()
  if (current && !state.things.some(t => t.id === current)) current = null
  const stamp = `${view} ${current} ${state.case} ${state.edits} ${state.things.map(t => t.id + t.changes)}`
  if (stamp !== shownAt && !document.body.classList.contains('home')) { shownAt = stamp; await load() }
}
const load = () => ({ case: loadCase, dash: loadPage, graph: loadGraph, when: loadWhen })[view]()
async function loop() {
  let wait = 1500
  try { await refresh(); wait = state.things.some(t => t.waiting) ? 500 : 2500 } catch { wait = 5000 }
  setTimeout(loop, wait)
}
function place(where) {
  document.body.classList.toggle('home', where === 'home'); $('home').hidden = where !== 'home'
  VIEWS.forEach(v => { $(v).hidden = v !== where; $('t' + v).setAttribute('aria-selected', v === where) })
  if (where !== 'home') view = where
  if (where === 'graph') graph.size()
}
function goTo(id, where = 'dash', past) {
  if (id !== current) { filter = ''; marked = new Set(); drawnPage = '' }
  if (id) current = id
  const moved = where !== view || document.body.classList.contains('home'); shownAt = ''; place(where)
  if (!past) history.pushState({ view: where, id: current }, '')
  quiet(refresh()); if (moved || where === 'dash') document.querySelector('main').scrollTop = 0
}
function goHome(past) { place('home'); if (!past) history.pushState({ view: 'home' }, ''); quiet(loadCases()); quiet(loadNews()); $('q0').focus() }
// Back and forward go through what you looked at, like anywhere else.
addEventListener('popstate', ev => { const s = ev.state || { view: 'home' }; s.view === 'home' ? goHome(true) : goTo(s.id || current, s.view, true) })

async function search(text, input) {
  if (!text.trim()) return
  const r = await api('look', { text })
  input.value = $('g').textContent = $('g0').textContent = ''
  arrived(r)
}
function arrived(r) { goTo(r.id); if (r.found) say(`Found ${r.found}. Mark the ones you want and look them up.`) }
for (const [f, i] of [['ask', 'q'], ['ask0', 'q0']]) $(f).onsubmit = ev => { ev.preventDefault(); quiet(search($(i).value, $(i))) }
// A pasted report keeps its lines, which a search box would throw away.
for (const i of ['q', 'q0']) $(i).addEventListener('paste', ev => { const t = ev.clipboardData.getData('text'); if (t.includes('\n')) { ev.preventDefault(); quiet(search(t, $(i))) } })
// Says what it takes that for while it's still being typed.
let asking
for (const [i, g] of [['q', 'g'], ['q0', 'g0']]) $(i).oninput = () => { clearTimeout(asking); const text = $(i).value.trim(); if (!text) { $(g).textContent = ''; return } asking = setTimeout(() => quiet(api('guess', { text }).then(r => { if ($(i).value.trim() === text) $(g).textContent = r.kind })), 90) }
$('logo').onclick = () => goHome()
VIEWS.forEach(v => { $('t' + v).onclick = () => goTo(current || (state.things[0] || {}).id, v) })
$('mode').onchange = ev => quiet(api('mode', { mode: ev.target.value }).then(() => say({ all: 'Asking everyone.', quiet: "No DNS, so nothing reaches their name servers.", local: 'Only the lists on this machine. Nobody gets asked.' }[ev.target.value])))

function drawTrail() {
  const now = JSON.stringify([current, state.things.map(t => [t.id, t.depth, !!t.waiting, t.lead, t.verdict, t.noted])])
  if (now === drawnTrail) return
  drawnTrail = now
  const box = $('trail'), at = document.activeElement && document.activeElement.dataset.id
  box.replaceChildren(...state.things.map(t => {
    const b = el('button', 'thing'); b.dataset.id = t.id
    b.style.paddingLeft = 8 + Math.min(t.depth, 5) * 14 + 'px'
    b.setAttribute('aria-current', t.id === current)
    const v = el('span', 'v', middle(t.value, 26)); v.title = t.value
    if (t.lead) v.append(el('small', '', t.lead))
    b.append(t.waiting ? el('span', 'spin') : icon(t), v)
    if (t.verdict) b.append(stamp(t.verdict))
    b.onclick = () => goTo(t.id, view === 'case' ? 'dash' : view)
    return b
  }))
  if (at) box.querySelectorAll('button').forEach(b => { if (b.dataset.id === at) b.focus() })
}
const showCurrent = () => { const b = $('trail').querySelector('[aria-current=true]'); if (b) b.scrollIntoView({ block: 'nearest' }) }

// ---- files ----
const CLIP = 'M20 11l-8.500 8.500a5 5 0 0 1-7-7L13 4a3.400 3.400 0 0 1 4.800 4.800L9.500 17a1.700 1.700 0 0 1-2.400-2.400L15 6.800'
document.querySelectorAll('.pickfile').forEach(b => { const i = icon({ type: 'paste' }); i.style.color = ''; i.firstChild.setAttribute('d', CLIP); b.append(i); b.onclick = () => $('file').click() })
$('file').onchange = ev => { if (ev.target.files[0]) quiet(take(ev.target.files[0])); ev.target.value = '' }
async function take(file) {
  if (file.size > 80 * 1024 * 1024) return say("That's more than 80 MB, which is more than scout reads.")
  say(`Reading ${file.name}`)
  const r = await api('drop?' + params({ name: file.name }), undefined, file)
  arrived(r); say(r.found ? `That's ${r.what}, with ${r.found} things in it.` : `That's ${r.what}. ${r.what === 'text' || r.what.includes('PDF') ? '' : 'Looking up its hash; the file stays here.'}`)
}
let over = 0
const files = ev => ev.dataTransfer && [...ev.dataTransfer.types].includes('Files')
addEventListener('dragenter', ev => { if (files(ev)) { over++; $('drop').hidden = false } })
addEventListener('dragleave', ev => { if (files(ev) && --over <= 0) { over = 0; $('drop').hidden = true } })
addEventListener('dragover', ev => { if (files(ev)) ev.preventDefault() })
addEventListener('drop', ev => { if (!files(ev)) return; ev.preventDefault(); over = 0; $('drop').hidden = true; const f = ev.dataTransfer.files[0]; if (f) quiet(take(f)) })

// ---- what you say about it ----
// Typing saves itself a moment after you stop, and right away when you leave the box.
function saving(box, done, save) {
  let timer, last = box.value
  const now = () => { clearTimeout(timer); if (box.value === last) return; last = box.value; quiet(save(last).then(() => { done.textContent = 'Saved' })) }
  box.oninput = () => { done.textContent = ''; clearTimeout(timer); timer = setTimeout(now, 700) }
  box.onblur = now
}
function judge(now, set) {
  const g = el('div', 'judge'); g.setAttribute('role', 'radiogroup'); g.setAttribute('aria-label', 'Your verdict')
  Object.keys(JUDGE).forEach(v => { const b = act('', () => set(now === v ? 'none' : v)); b.setAttribute('role', 'radio'); b.setAttribute('aria-checked', now === v); b.append(stamp(v), v); b.firstChild.setAttribute('aria-hidden', 'true'); g.append(b) })
  return g
}
const SURE = ['low', 'moderate', 'high']
function choice(list, now, label) { const s = el('select'); s.setAttribute('aria-label', label); list.forEach(([v, t]) => { const o = el('option', '', t); o.value = v; s.append(o) }); if (now) s.value = now; return s }
let named
function offerNames() { if (named) return; named = true; quiet(api('names').then(r => { const seen = new Set(); $('names').replaceChildren(...[...r.yours, ...r.crews].filter(n => !seen.has(n.toLowerCase()) && seen.add(n.toLowerCase())).map(n => { const o = el('option'); o.value = n; return o })); if (!r.crews.length) named = false })) }
// Aligning one or several with somebody: a crew everyone knows, or a cluster you just named.
function alignForm(ids, done) {
  offerNames()
  const f = el('form', 'form'), who = el('input'), sure = choice(SURE.map(s => [s, `${s} confidence`]), 'moderate', 'How sure'), why = el('textarea'), row = el('div', 'row')
  who.type = 'text'; who.placeholder = 'a crew, or a name for your own cluster'; who.setAttribute('aria-label', 'Align with'); who.setAttribute('list', 'names'); who.required = true; why.placeholder = 'why (optional)'; why.setAttribute('aria-label', 'Why')
  const go = el('button', 'main', ids.length > 1 ? `Align these ${ids.length}` : 'Align'); go.type = 'submit'
  row.append(sure, go, act('Cancel', () => done(false), 'quiet')); f.append(who, why, row)
  f.onsubmit = ev => { ev.preventDefault(); quiet((async () => { for (const id of ids) await api('align', { id, to: who.value, sure: sure.value, why: why.value }); named = false; say(`Aligned with ${who.value.trim()}, ${sure.value} confidence.`); done(true) })()) }
  setTimeout(() => who.focus()); return f
}
function linkForm(from, to, done) {
  const f = el('form', 'form'), others = state.things.filter(t => t.id !== from && t.type !== 'paste'), which = to ? null : choice(others.map(t => [t.id, middle(t.value, 44)]), null, 'Link to'), why = el('input'), row = el('div', 'row')
  why.type = 'text'; why.required = true; why.placeholder = 'what links them, like "same panel kit"'; why.setAttribute('aria-label', 'What links them')
  const go = el('button', 'main', 'Link them'); go.type = 'submit'
  row.append(go, act('Cancel', () => done(false), 'quiet')); if (which) f.append(which); f.append(why, row)
  f.onsubmit = ev => { ev.preventDefault(); quiet(api('draw', { a: from, b: to || which.value, why: why.value }).then(() => { say('Linked.'); done(true) })) }
  setTimeout(() => (which || why).focus()); return f
}
const again = () => { shownAt = ''; drawnPage = ''; return refresh() }
const drop_ = (label, fn) => { const x = act('×', fn, 'x'); x.setAttribute('aria-label', label); x.title = label; return x }

function yourTake(p) {
  const s = part('Your take'), m = el('div', 'mine'), row = el('div', 'row'), slot = el('div'), note = el('textarea'), done = el('div', 'saved')
  m.append(judge(p.verdict, v => quiet(api('note', { id: p.id, verdict: v }).then(again))))
  m.firstChild.style.marginBottom = '10px'
  p.aligned.forEach(a => {
    const o = el('div', 'own'), t = el('div'); if (a.by) t.title = 'Suggested by Claude, kept by you'; t.append('Aligned with ', act(a.to, () => lookUp([{ id: `name:${a.to}`, rel: 'aligned with' }]), 'inline'), `, ${a.sure} confidence`); if (a.why) t.append(el('div', 'src', a.why))
    o.append(t, drop_(`Take back the alignment with ${a.to}`, () => quiet(api('unalign', { id: p.id, to: a.to }).then(again)))); m.append(o)
  })
  p.drawn.forEach(d => { const o = el('div', 'own'), t = el('div'); t.append('Linked to ', act(middle(bare(d.id), 40), () => state.things.some(x => x.id === d.id) ? goTo(d.id) : lookUp([{ id: d.id, rel: d.why }]), 'inline mono'), `, ${d.why}`); o.append(t, drop_('Take the link back', () => quiet(api('erase', { a: p.id, b: d.id }).then(again)))); m.append(o) })
  const close = did => { slot.replaceChildren(); row.hidden = false; if (did) quiet(again()) }
  row.append(act('Align with...', () => { row.hidden = true; slot.replaceChildren(alignForm([p.id], close)) }))
  if (state.things.filter(t => t.type !== 'paste').length > 1) row.append(act('Link to...', () => { row.hidden = true; slot.replaceChildren(linkForm(p.id, null, close)) }))
  note.value = p.note || ''; note.placeholder = 'Your notes. They go in the report.'; note.setAttribute('aria-label', 'Your notes'); saving(note, done, text => api('note', { id: p.id, text }))
  m.append(slot, row, note, done); s.append(m); return s
}

// ---- the dashboard ----
async function loadPage() {
  if (!current) { $('dash').replaceChildren(el('p', 'empty', 'Nothing here yet. Search for something, or paste a report.')); return }
  const id = current, p = await api('thing', params({ id })); if (id !== current) return
  // Nothing new, or you're in the middle of typing: leave the page as it is.
  const now = JSON.stringify(p), a = document.activeElement
  if (now === drawnPage || ($('dash').dataset.id === id && a && $('dash').contains(a) && /TEXTAREA|SELECT/.test(a.tagName + (a.type === 'text' ? 'TEXTAREA' : '')))) return
  drawnPage = now; $('dash').dataset.id = id; drawPage(p)
}
function drawPage(p) {
  const box = $('dash'), typing = document.activeElement && document.activeElement.id === 'lf'
  document.body.classList.toggle('brief', !state.explain)
  const top = el('div', 'top'), id = el('div'), acts = el('div', 'acts'), kind = el('div', 'kind')
  kind.append(icon(p), el('span', '', p.kind)); if (p.waiting) kind.append(el('span', 'spin'), el('span', '', `waiting on ${p.waiting}`))
  id.append(kind, el('h1', '', p.value), el('p', 'what', p.what))
  const sw = el('label', 'src'); sw.style.cssText = 'display:flex;gap:7px;align-items:center;cursor:pointer;padding:6px 4px'
  const cb = el('input'); cb.type = 'checkbox'; cb.id = 'explain'; cb.checked = state.explain; cb.onchange = () => explain(cb.checked)
  sw.append(cb, 'explain things'); acts.append(sw)
  if (p.type !== 'paste') acts.append(act('Copy', () => copy(p.value)), act('Copy defanged', () => copy(p.safe)), act(p.watched ? 'Stop watching' : 'Watch it', () => quiet(api('watch', { id: p.id }).then(r => { say(r.watched ? 'Watching. What changes shows up on the first page, and "scout timer on" checks every six hours.' : 'Not watching it anymore.'); return again() }))), act('Look again', () => quiet(api('again', { id: p.id }).then(again))))
  acts.append(act('Remove', () => quiet(api('remove', { id: p.id }).then(() => { const i = state.things.findIndex(t => t.id === p.id), next = state.things[i + 1] || state.things[i - 1]; next ? goTo(next.id) : goHome() }))))
  top.append(id, acts)

  const left = el('div'), right = el('div')
  if (p.seen.length) {
    const s = part('You have seen this before')
    p.seen.forEach(c => {
      const d = el('div', 'tie'), line = el('div'); line.append(act(c.title || c.case, () => openCase(c.case, p.id), 'inline')); if (c.verdict) line.append(' ', stamp(c.verdict))
      line.append(` ${c.at ? `on ${c.at}, ` : ''}${c.how}`); d.append(line)
      c.aligned.forEach(a => d.append(el('div', 'src', `You aligned it with ${a.to}, ${a.sure} confidence.${a.why ? ' ' + a.why : ''}`)))
      if (c.note) d.append(el('div', 'src', c.note)); s.append(d)
    }); left.append(s)
  }
  if (p.leads.length) {
    const s = part('Who people say it is'), who = el('div', 'who')
    p.leads.forEach(l => {
      const d = el('div'); d.append(l.id ? act(l.name, () => lookUp([{ id: l.id, rel: `named by ${l.source}` }])) : el('b', '', l.name))
      const why = el('span', 'src', `${l.why} (${l.source})`); d.append(why); if (l.link) why.append(' ', page_(l.link))
      who.append(d)
    }); s.append(who); left.append(s)
  }
  if (p.under.length) {
    const s = part('What you put under this name', String(p.under.length))
    p.under.forEach(u => { const d = el('div', 'tie'), line = el('div'); line.append(act(u.value, () => u.case ? openCase(u.case, u.id) : goTo(u.id), 'inline mono'), ` ${u.kind}, ${u.sure} confidence`); d.append(line); if (u.case || u.why) d.append(el('div', 'src', [u.case && `in ${u.case}`, u.why].filter(Boolean).join(': '))); s.append(d) })
    left.append(s)
  }
  let about = null
  p.groups.forEach(g => {
    const s = part(g.name, g.about && g.about !== about ? `about ${g.about}` : ''); about = g.about
    const dl = el('dl'); let before = ''
    g.facts.forEach(f => {
      const row = el('div', 'fact'), dd = el('dd', f.tone || '', f.value)
      dd.append(el('span', 'src', f.source)); if (f.open) dd.append(' ', page_(f.open))
      row.append(el('dt', '', f.label === before ? '' : f.label), dd)
      if (f.means && f.label !== before) row.append(el('dd', 'means', f.means))
      before = f.label; dl.append(row)
    })
    s.append(dl); left.append(s)
  })
  if (!p.groups.length && !p.leads.length && !p.under.length) left.append(el('p', 'empty', p.waiting ? 'Waiting for the first answer.' : 'Nobody knows anything about it. That can mean new, rare or wrong.'))
  if (p.type !== 'paste') right.append(yourTake(p))
  right.append(tiesPart(p.ties, p.id), linksPart(p))
  const cols = el('div', 'cols'); cols.append(left, right)
  box.replaceChildren(top, cols, askedPart(p))
  if (typing) { const f = $('lf'); if (f) { f.focus(); f.setSelectionRange(f.value.length, f.value.length) } }
}
function explain(on) { state.explain = on; quiet(api('explain', { on })); document.body.classList.toggle('brief', !on); const c = $('explain'); if (c) c.checked = on }
const page_ = url => { const b = act('read it', () => quiet(api('open', { url }))); b.className = 'inline src'; b.style.textDecoration = 'underline'; return b }

function tiesPart(ties, but, title = 'In common with the rest', most = 8) {
  const s = part(title)
  if (!ties.length) return el('span')
  ties.slice(0, most).forEach(t => {
    const d = el('div', 'tie'), line = el('div')
    line.append(el('b', t.strength, t.strength + ' '), `${t.what}: `, el('span', 'mono', t.value)); d.append(line)
    const ul = el('ul'), who = t.how.filter(h => h.id !== but); who.slice(0, 8).forEach(h => { const li = el('li'); li.append(act(middle(h.value, 46), () => goTo(h.id), 'inline'), `, ${h.how}`); ul.append(li) }); if (t.n - (who.length < t.how.length) > 8) ul.append(el('li', '', `and ${t.n - (who.length < t.how.length) - 8} more`)); d.append(ul, el('div', 'means', t.means)); s.append(d)
  })
  if (ties.length > most) s.append(act(`Show all ${ties.length}`, ev => ev.target.parentNode.replaceWith(tiesPart(ties, but, title, 999)), 'quiet'))
  return s
}
const lookUp = things => quiet(api('look', { things, from: current }).then(r => { marked = new Set(); if (r.ids.length === 1) goTo(r.ids[0], view === 'graph' ? 'graph' : 'dash'); else { say(`Looking up ${r.ids.length}. They're on the left.`); return again() } }))

function linksPart(p) {
  const s = part('What it leads to', p.links.length ? String(p.links.length) : '')
  if (!p.links.length) { s.append(el('p', 'empty', p.waiting ? '' : 'Nothing further.')); return s }
  const tools = el('div', 'tools'), f = el('input'); f.type = 'search'; f.id = 'lf'; f.placeholder = 'filter'; f.value = filter; f.setAttribute('aria-label', 'Filter what it leads to')
  const all = act('', () => { const l = shown(), every = l.every(x => marked.has(x.id)); l.forEach(x => every ? marked.delete(x.id) : marked.add(x.id)); list() }), go = act('', () => lookUp(p.links.filter(l => marked.has(l.id)).slice(0, 40).map(l => ({ id: l.id, rel: l.rel }))), 'main')
  const box = el('div'), shown = () => p.links.filter(l => !filter || (l.value + ' ' + l.rel + ' ' + (l.note || '') + ' ' + l.kind).toLowerCase().includes(filter.toLowerCase()))
  const count = () => { const l = shown(); go.hidden = !marked.size; go.textContent = marked.size > 40 ? 'Look up the first 40' : `Look up ${marked.size}`; all.textContent = l.length && l.every(x => marked.has(x.id)) ? 'Unmark all' : 'Mark all' }
  const list = () => {
    const told = new Set(), hits = shown()
    box.replaceChildren(...hits.slice(0, 150).map(l => {
      const r = el('div', 'link' + (l.common ? ' common' : '')), c = el('input'); c.type = 'checkbox'; c.checked = marked.has(l.id); c.setAttribute('aria-label', `Mark ${l.value}`)
      c.onchange = () => { c.checked ? marked.add(l.id) : marked.delete(l.id); count() }
      const v = act(l.value, () => l.done ? goTo(l.id) : l.open ? quiet(api('open', { url: l.open })) : lookUp([{ id: l.id, rel: l.rel }]), 'v' + (l.hot ? ' bad' : ''))
      const b = act(l.open ? 'Read' : l.done ? 'Open' : 'Look up', v.onclick, 'go')
      r.append(c, icon(l), v, b, el('div', 'r', [l.rel, l.note].filter(Boolean).join(', ')))
      if (l.means && !told.has(l.means)) { told.add(l.means); const m = el('div', 'means', l.means[0].toUpperCase() + l.means.slice(1) + '.'); m.style.gridColumn = '3 / -1'; r.append(m) }
      return r
    })); if (hits.length > 150) box.append(el('p', 'empty', `And ${hits.length - 150} more. The filter finds them.`)); if (!hits.length) box.append(el('p', 'empty', 'Nothing matches that.')); count()
  }
  f.oninput = () => { filter = f.value; list() }
  tools.append(f, all, go); s.append(tools, box); list()
  return s
}
function askedPart(p) {
  const by = k => Object.entries(p.asked).filter(([, v]) => k(v)), n = by(v => v === 'ok' || v === 'nothing').length
  const bad = by(v => !['ok', 'nothing', 'asking'].includes(v) && !v.startsWith('skipped')), off = by(v => v.startsWith('skipped'))
  let t = n ? `${n} ${n === 1 ? 'place' : 'places'} answered, ${p.at}.` : ''
  if (bad.length) t += ` No answer from ${bad.map(([k, v]) => `${k} (${v})`).join(', ')}.`
  if (off.length) t += ` Left out: ${off.map(([k, v]) => `${k} (${v.replace('skipped: ', '')})`).join(', ')}.`
  return el('p', 'asked', t)
}

// ---- the case ----
let about = null
async function loadCase() {
  const c = await api('case_page'), box = $('case')
  if (!about || about.name !== c.name) { about = { name: c.name, head: caseHead(c), rest: el('div') }; box.replaceChildren(el('h1', 'off', 'Case'), ...about.head, about.rest) }
  const says = el('div', 'says'); says.append(...c.says.map(s => el('p', '', s)))
  if (!c.rows.length) { about.rest.replaceChildren(el('p', 'empty', 'Nothing in this case yet. Search for something, paste a report or drop a file.')); return }
  const table = el('table'), wrap = el('div', 'scroll'), head = el('tr'), s = part('Everything in it', String(c.rows.length)); ['Indicator', 'Kind', 'Your verdict', 'In short'].forEach(t => head.append(el('th', '', t))); table.append(head)
  c.rows.forEach(r => {
    const tr = el('tr'), v = el('td'), k = el('td', 'k', r.kind), j = el('td', 'k'), t = el('td')
    v.style.minWidth = '220px'; v.append(cell(r, act(r.value, () => goTo(r.id), 'v')))
    const sel = choice([['none', '–'], ...Object.keys(JUDGE).map(x => [x, x])], r.verdict || 'none', `Your verdict on ${r.value}`); sel.onchange = () => quiet(api('note', { id: r.id, verdict: sel.value }).then(again)); j.append(sel)
    if (r.aligned.length) { const d = el('div'); d.append('You: ', el('b', 'strong', r.aligned.join(', '))); t.append(d) }
    if (r.leads.length) t.append(el('div', 'strong', r.leads.join(', ')))
    if (r.waiting) t.append(el('div', 'src', `waiting on ${r.waiting}`)); else if (r.short) t.append(el('div', 'src', r.short))
    if (r.note) t.append(el('div', '', r.note))
    tr.append(v, k, j, t); table.append(tr)
  })
  wrap.append(table); s.append(wrap); about.rest.replaceChildren(says, aiPart(c), s, tiesPart(c.ties, null, 'What ties them together', 10))
}
function caseHead(c) {
  const h = el('div', 'heading'), title = el('input'), by = el('input', 'by'), tlp = choice([['', 'no TLP'], ...['CLEAR', 'GREEN', 'AMBER', 'AMBER+STRICT', 'RED'].map(t => ['TLP:' + t, 'TLP:' + t])], c.tlp || '', 'TLP marking'), words = el('textarea'), done = el('div', 'saved')
  title.type = by.type = 'text'; title.value = c.title || ''; title.placeholder = c.name; title.setAttribute('aria-label', 'Title'); by.value = c.author || ''; by.placeholder = 'author'; by.setAttribute('aria-label', 'Author')
  words.value = c.words || ''; words.placeholder = 'Your assessment. It goes on top of the report.'; words.setAttribute('aria-label', 'Your assessment'); words.style.minHeight = '104px'
  saving(title, done, v => api('about', { title: v }).then(refresh)); saving(by, done, v => api('about', { author: v })); saving(words, done, v => api('about', { words: v })); tlp.onchange = () => quiet(api('about', { tlp: tlp.value }).then(() => { done.textContent = 'Saved' }))
  h.append(title, by, tlp); const m = el('div', 'mine'); m.append(words, done); return [h, m]
}

// ---- the investigator ----
let aiWas = ''
function aiButton() {
  const a = state.ai || {}, busy = a.state === 'running'
  $('ai').replaceChildren(...(busy ? [el('span', 'spin'), 'Investigating'] : ['Investigate'])); $('ai').className = busy ? 'busy' : ''
  if (aiWas === 'running' && a.state === 'done') say('Claude handed in its findings. They are on the Case page.')
  if (aiWas === 'running' && a.state === 'failed') say(`The investigation stopped: ${a.problem}.`)
  aiWas = a.state || ''
}
$('ai').onclick = () => {
  const a = state.ai || {}
  if (a.state === 'running') return goTo(null, 'case')
  if (!state.things.some(t => t.type !== 'paste')) return say('Look something up first.')
  if (!a.can) return say('This needs the claude command. Install Claude Code, log in once, and try again.')
  if (state.mode === 'local') return say("You're in local mode, where nothing leaves this machine. This would send the case to Claude, so switch modes first.")
  const closed = ['TLP:RED', 'TLP:AMBER+STRICT'].includes(state.tlp)
  $('ain').value = String([0, 10, 25, 50].reduce((x, n) => Math.abs(n - a.lookups) < Math.abs(x - a.lookups) ? n : x)); $('aisure').checked = false; $('aitlp').hidden = !closed
  $('aitlp').lastElementChild.textContent = `This case is marked ${state.tlp}. It's fine to send it to Claude.`
  $('aisays').textContent = `This sends the case to Claude (${a.model}), through the Claude Code login on this machine: every indicator and what the services said about it. Phone numbers, sign-in names, key IDs and the like are left out, unless they sit inside other text. It can only use scout's lookups, on things scout already found, and what it concludes stays a suggestion until you keep it.`
  $('aibox').showModal(); $('aiq').focus()
}
$('aino').onclick = () => $('aibox').close()
$('aigo').onclick = () => {
  if (!$('aitlp').hidden && !$('aisure').checked) return say('Tick the box about the TLP marking first, or cancel.')
  quiet(api('investigate', { question: $('aiq').value, lookups: Number($('ain').value), notes: $('ainotes').checked, sure: $('aisure').checked }).then(() => { $('aibox').close(); goTo(null, 'case') }))
}
const sureTag = s => el('span', { high: 'strong', moderate: 'some', low: 'weak' }[s], `${s} confidence`)
function aiPart(c) {
  const box = el('div'), a = state.ai || {}, here = a.case === state.case
  if (here && a.state === 'running') {
    const s = part('Claude is working on it', `${a.left} ${a.left === 1 ? 'lookup' : 'lookups'} left`), list = el('ol', 'steps'); s.append(el('p', 'src', a.question))
    a.steps.slice(-8).forEach(x => { const li = el('li', x.kind, x.says); if (x.kind === 'look') li.append(el('div', 'src mono', x.ids.map(i => middle(bare(i), 44)).join('  '))); list.append(li) })
    const now = el('li'); now.append(el('span', 'spin'), ' Thinking'); list.append(now); s.append(list, act('Stop', () => quiet(api('stop', {}).then(again)))); box.append(s)
  } else if (here && a.state === 'failed') { const s = part('The investigation stopped'); s.append(el('p', 'src', a.problem), act('Try again', () => $('ai').click())); box.append(s) }
  c.asked.forEach((f, i) => box.append(findings(f, i === 0)))
  return box
}
// Its sentences, with everything in the case that they mention made short and clickable.
function told(text) {
  const known = state.things.filter(t => t.type !== 'paste' && t.value.length > 5).sort((a, b) => b.value.length - a.value.length); let bits = [text]
  known.forEach(t => { bits = bits.flatMap(b => typeof b !== 'string' ? [b] : b.split(t.value).flatMap((x, i) => { if (!i) return [x]; const k = act(middle(t.value, 22), () => goTo(t.id), 'inline mono'); k.title = t.value; return [k, x] })) })
  // Anything long it names that isn't in the case only gets shortened.
  return bits.map(b => typeof b === 'string' ? b.replace(/\b[A-Za-z0-9]{26,}\b/g, m => middle(m, 22)) : b)
}
function findings(f, open) {
  const s = el('details', 'found'), top = el('summary'); s.open = open; top.append(el('b', '', f.question), el('span', 'src', ` ${new Date(f.at).toLocaleString('en-US', { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })}`)); const say_ = el('p', 'answer'); say_.append(...told(f.answer)); s.append(top, say_)
  const cite = refs => { const d = el('div', 'refs'), several = new Set(refs.map(r => r.id)).size > 1; refs.forEach(r => { const b = act('', () => r.id === 'ties' ? 0 : goTo(r.id), 'inline'); if (several && r.id !== 'ties') b.append(el('span', 'mono', middle(bare(r.id), 18)), ' '); b.append(`${r.label}: `, middle(r.value, 80), el('span', 'src', ` (${r.source})`)); d.append(b) }); return d }
  f.claims.forEach(c => { const d = el('div', 'tie'), l = el('div'); l.append(...told(c.says), ' ', sureTag(c.sure)); d.append(l); if (c.against) { const x = el('div', 'src'); x.append('Against it: ', ...told(c.against)); d.append(x) } d.append(cite(c.refs)); s.append(d) })
  const offer = (title, list, words, what) => {
    if (!list.length) return
    s.append(el('h2', 'sub', title)); list.forEach((x, n) => { const d = el('div', 'offer'), t = el('div'); t.append(...words(x)); if (what === 'alignment') { const w = el('div', 'src'); w.append(...told(x.why)); t.append(w) }; d.append(t, x.kept ? el('span', 'src', 'Kept') : act('Keep', () => quiet(api('keep', { at: f.at, what, n }).then(() => { say('Kept, as yours. Change or take it back on its dashboard.'); return again() })))); s.append(d) })
  }
  offer('It would align', f.alignments, x => [act(middle(bare(x.id), 46), () => goTo(x.id), 'inline mono'), ' with ', el('b', 'strong', x.to), ', ', sureTag(x.sure)], 'alignment')
  offer('It would link', f.links, x => [act(middle(bare(x.a), 34), () => goTo(x.a), 'inline mono'), ' and ', act(middle(bare(x.b), 34), () => goTo(x.b), 'inline mono'), ': ', ...told(x.why)], 'link')
  if (f.next && f.next.length) { s.append(el('h2', 'sub', 'What it would check next')); const ul = el('ul', 'next'); f.next.forEach(n => { const li = el('li'); li.append(...told(n)); ul.append(li) }); s.append(ul) }
  const foot = el('p', 'asked', `Written by an AI (${f.model}) from this case, with ${f.lookups} ${f.lookups === 1 ? 'lookup' : 'lookups'} of its own. Check it before you rely on it. Only what you keep goes in the report. `)
  foot.append(act('Throw this away', () => quiet(api('forget', { at: f.at }).then(again)), 'inline src')); foot.lastChild.style.textDecoration = 'underline'; s.append(foot); return s
}

// ---- when ----
let lanes
async function loadWhen() {
  const w = await api('timeline')
  if (!w.events.length) { $('lanes').hidden = true; $('together').replaceChildren(el('p', 'empty', 'Nothing in this case has a date yet.')); return }
  $('lanes').hidden = false; lanes ||= Lanes($('lanes'), { open: l => goTo(l.id) }); lanes.load(w)
  const out = []
  if (w.together.length) {
    const s = part('Started within days of each other')
    w.together.forEach(g => { const d = el('div', 'tie'), l = el('div'); l.append(act(g.from === g.to ? g.from : `${g.from} to ${g.to}`, () => lanes.near(g.from, g.to), 'inline')); d.append(l); const ul = el('ul'); g.who.forEach(x => { const li = el('li'); li.append(act(x.label, () => goTo(x.id), 'inline mono'), `, ${x.what}${g.from === g.to ? '' : ' ' + x.on}`); ul.append(li) }); d.append(ul); s.append(d) })
    s.append(el('p', 'means', 'People often set up several things in one sitting. Popular days are popular for everyone though, so look for a second reason.')); out.push(s)
  }
  const s = part('Every date', String(w.events.length)), wrap = el('div', 'scroll'), t = el('table'), head = el('tr'), name = Object.fromEntries(w.lanes.map(l => [l.id, l])); ['When', 'Indicator', 'What', 'Source'].forEach(x => head.append(el('th', '', x))); t.append(head)
  w.events.slice().reverse().slice(0, 400).forEach(e => { const tr = el('tr'), v = el('td'), what = el('td', '', e.what); v.append(cell(name[e.id], act(middle(name[e.id].label, 34), () => goTo(e.id), 'v'))); if (e.detail) what.append(el('div', 'src', e.detail)); tr.append(el('td', 'k', e.on), v, what, el('td', 'k src', e.source)); t.append(tr) })
  wrap.append(t); s.append(wrap); out.push(s); $('together').replaceChildren(...out)
}

// ---- the graph ----
const graph = Graph($('c'), { open: expand, menu, say, pick: side, moved: () => { if (graph.layout === 'yours') quiet(api('arrange', { places: graph.where })) } })
let graphOf = null
// The dots start below the buttons, however many rows those take.
new ResizeObserver(() => { const h = document.querySelector('#graph .bar').offsetHeight; if (h) { graph.top = h + 20; graph.size() } }).observe(document.querySelector('#graph .bar'))
async function loadGraph() {
  graph.waiting = new Set(state.things.filter(t => t.waiting).map(t => t.id))
  const g = await api('graph', params({ per: 14 }))
  // A case you arranged opens the way you left it.
  if (graphOf !== g.name) { graphOf = g.name; const l = Object.keys(g.places).length ? 'yours' : $('layout').value === 'yours' ? 'loose' : $('layout').value; $('layout').value = l; graph.load(g); graph.set({ layout: l }) } else graph.load(g)
  $('unhide').hidden = !graph.hidden
}
for (const [id, prop] of [['layout', 'value'], ['lone', 'checked'], ['commons', 'checked'], ['words', 'checked']]) $(id).onchange = ev => graph.set({ [id]: ev.target[prop] })
$('find').oninput = ev => graph.set({ find: ev.target.value })
$('zin').onclick = () => graph.zoom(1.25); $('zout').onclick = () => graph.zoom(0.8); $('zfit').onclick = () => graph.fit()
$('unhide').onclick = () => { graph.show(); $('unhide').hidden = true }
$('keep').onclick = () => quiet(api('arrange', { places: graph.where }).then(loadGraph).then(() => { $('layout').value = 'yours'; graph.set({ layout: 'yours' }); say('Kept. Dragging a dot saves from now on.') }))
$('shoot').onclick = () => quiet((async () => { const p = await graph.picture(); if (!p) return say('Nothing to take a picture of yet.'); const r = await api('picture', undefined, p); say(r.copied ? `Copied, and saved as ${r.path}` : `Saved as ${r.path}`) })())

// What's picked, in words, beside the graph.
let picked = ''
function side(list) {
  const box = $('side'), was = !box.hidden; box.hidden = !list.length; $('graph').classList.toggle('open', !!list.length); if (was === box.hidden) requestAnimationFrame(graph.size)
  const now = JSON.stringify([list.map(n => [n.id, n.size, n.verdict]), list.length === 1 && list[0].links.map(e => e.a.id + e.b.id + e.rel)]); if (!list.length) { picked = ''; return } if (now === picked) return
  picked = now
  const close = drop_('Close', () => graph.pick([])); close.className = 'round'; close.style.float = 'right'
  const row = el('div', 'row'), slot = el('div'), looked = list.filter(n => n.size === 3), fresh = list.filter(n => n.size !== 3 && n.type !== 'fact'), form = f => { slot.replaceChildren(f) }, done = did => { slot.replaceChildren(); if (did) { picked = ''; quiet(again()) } }
  slot.style.marginTop = '10px'
  if (list.length > 1) {
    box.replaceChildren(close, el('h2', '', `${list.length} picked`), row, slot)
    if (fresh.length) row.append(act(fresh.length > 1 ? `Look up ${fresh.length}` : 'Look up one', () => expand(fresh), 'main'))
    if (looked.length) row.append(act(looked.length > 1 ? `Align ${looked.length} with...` : 'Align one with...', () => form(alignForm(looked.map(n => n.id), done))))
    if (list.length === 2 && list.every(n => n.type !== 'fact')) row.append(act('Link these two...', () => form(linkForm(list[0].id, list[1].id, done))))
    row.append(act('Copy', () => copy(list.map(n => bare(n.id)).join('\n'))), act('Hide', () => hideDots(list)))
    list.slice(0, 60).forEach(n => { const d = el('div', 'rel'); d.append(act(n.label, () => graph.pick([n.id]))); box.append(d) }); return
  }
  const n = list[0], kind = el('div', 'kind'); kind.append(icon(n), n.kind); if (n.verdict) kind.append(stamp(n.verdict))
  box.replaceChildren(close, kind, el('h2', '', n.label), row, slot)
  if (n.type !== 'fact') {
    row.append(n.size === 3 ? act('Open its dashboard', () => goTo(n.id), 'main') : act('Look it up', () => expand([n]), 'main'))
    if (n.size === 3) row.append(act('Align with...', () => form(alignForm([n.id], done))))
    row.append(act('Copy', () => copy(bare(n.id))))
  }
  row.append(act('Hide', () => hideDots([n])))
  const facts = el('div'); box.append(facts)
  if (n.size === 3) quiet(api('thing', params({ id: n.id })).then(p => {
    if (!graph.picked.some(x => x.id === n.id)) return
    const out = [], head = t => out.push(el('h3', '', t))
    if (p.verdict || p.note || p.aligned.length) { head('Your take'); if (p.verdict) out.push(el('div', '', p.verdict[0].toUpperCase() + p.verdict.slice(1))); p.aligned.forEach(a => out.push(el('div', '', `Aligned with ${a.to}, ${a.sure} confidence`))); if (p.note) out.push(el('div', 'src', p.note)) }
    if (p.leads.length) { head('Who people say it is'); p.leads.slice(0, 5).forEach(l => { const d = el('div'); d.append(el('b', 'strong', l.name), el('div', 'src', `${l.why} (${l.source})`)); out.push(d) }) }
    const known = new Map(); p.groups.flatMap(g => g.facts).filter(f => f.label !== 'report' && f.label !== 'could also be').forEach(f => { known.has(f.label) ? known.get(f.label).more++ : known.set(f.label, { ...f, more: 0 }) })
    if (known.size) { head('What is known'); const dl = el('dl'); [...known.values()].slice(0, 9).forEach(f => { const r = el('div', 'fact'); r.append(el('dt', '', f.label), el('dd', f.tone || '', (f.value.length > 160 ? f.value.slice(0, 158) + '\u2026' : f.value) + (f.more ? ` and ${f.more} more` : ''))); dl.append(r) }); out.push(dl) }
    facts.replaceChildren(...out)
  }))
  box.append(el('h3', '', n.type === 'fact' ? 'Shared by' : `Connected to ${n.links.length}`))
  n.links.slice(0, 80).forEach(e => { const o = e.a === n ? e.b : e.a, d = el('div', 'rel'); d.append(act(o.label, () => graph.pick([o.id])), el('div', e.mine ? 'strong' : 'src', e.a === n ? e.rel : `${e.rel} (from it)`)); if (e.drawn) d.append(act('Take this link back', () => quiet(api('erase', { a: e.a.id, b: e.b.id }).then(() => { picked = ''; return again() })), 'src')); box.append(d) })
}
const hideDots = l => { graph.hide(l); $('unhide').hidden = false }

function expand(list) {
  const go = list.filter(n => n.type !== 'fact' && n.size !== 3)
  if (!go.length) return list[0] && list[0].type !== 'fact' ? goTo(list[0].id) : say("That one is something they share, so there's nothing to look up.")
  if (go.length > 40) return say('40 at a time is as much as the free services take.')
  const from = go[0].links.map(e => e.a === go[0] ? e.b : e.a).find(n => n.size === 3)
  quiet(api('look', { things: go.map(n => ({ id: n.id, rel: (n.links.find(e => e.a === from || e.b === from) || {}).rel })), from: from && from.id }).then(again))
}
function menu(n, many, x, y) {
  const m = $('menu'), add = (t, f) => { const b = act(t, () => { shut(); f() }); b.setAttribute('role', 'menuitem'); m.append(b) }
  m.replaceChildren(el('p', '', many.length > 1 ? `${many.length} picked` : `${n.kind}: ${middle(n.label, 60)}`))
  const fresh = many.filter(o => o.type !== 'fact' && o.size !== 3)
  if (fresh.length) add(fresh.length > 1 ? `Look up these ${fresh.length}` : 'Look it up', () => expand(fresh))
  if (many.length === 1 && n.size === 3) add('Open its dashboard', () => goTo(n.id))
  add('Copy', () => copy(many.map(o => bare(o.id)).join('\n'))); add('Copy defanged', () => copy(many.map(o => o.label).join('\n')))
  if (many.length === 1) add('Pick everything it touches', () => graph.pick([n.id, ...n.links.flatMap(e => [e.a.id, e.b.id])]))
  add('Hide', () => hideDots(many))
  if (many.length === 1) add('Hide what only it leads to', () => hideDots(n.links.map(e => e.a === n ? e.b : e.a).filter(o => o.links.length === 1 && o.size < 3)))
  m.hidden = false; const b = m.getBoundingClientRect(); m.style.left = Math.min(x, innerWidth - b.width - 8) + 'px'; m.style.top = Math.min(y, innerHeight - b.height - 8) + 'px'; m.querySelector('button').focus()
}
function shut() { $('menu').hidden = true }
addEventListener('pointerdown', ev => { if (!$('menu').contains(ev.target)) shut() })

// ---- keys ----
addEventListener('keydown', ev => {
  if (ev.key === 'Escape') return shut()
  if (ev.ctrlKey || ev.metaKey || ev.altKey || /INPUT|TEXTAREA|SELECT/.test(ev.target.tagName) || document.querySelector('dialog[open]')) return
  const home = document.body.classList.contains('home'), step = by => { const i = state.things.findIndex(t => t.id === current), t = state.things[Math.max(0, Math.min(state.things.length - 1, i + by))]; if (t && t.id !== current) { goTo(t.id, view === 'case' || view === 'when' ? 'dash' : view); setTimeout(showCurrent, 80) } }
  const go = { '/': () => (home ? $('q0') : $('q')).focus(), '?': () => $('help').showModal(), r: () => $('make').click(), i: () => $('ai').click(), e: () => explain(!state.explain), j: () => step(1), k: () => step(-1), 1: () => $('tcase').click(), 2: () => $('tdash').click(), 3: () => $('tgraph').click(), 4: () => $('twhen').click() }[ev.key]
  if (go) { ev.preventDefault(); go() }
})
$('hno').onclick = () => $('help').close()

// ---- the report, and the other cases ----
$('make').onclick = () => {
  const list = state.things.filter(t => t.type !== 'paste')
  if (!list.length) return say('Look something up first.')
  $('rtitle').value = state.title
  $('pick').replaceChildren(...list.map(t => { const l = el('label'), c = el('input'); c.type = 'checkbox'; c.checked = true; c.value = t.id; l.append(c, icon(t), el('span', 'mono', t.value)); return l }))
  $('report').showModal()
}
const write = format => quiet(api('report', { title: $('rtitle').value, ids: [...$('pick').querySelectorAll('input:checked')].map(c => c.value), explain: $('rexplain').checked, graph: $('rgraph').checked, timeline: $('rtime').checked, format }).then(r => { $('report').close(); say(`Wrote ${r.path}`) }))
$('rgo').onclick = () => write('html'); $('rmd').onclick = () => write('md'); $('rioc').onclick = () => write('ioc'); $('rno').onclick = () => $('report').close()

async function openCase(name, id) {
  await api('case', { name }); if ($('casebox').open) $('casebox').close(); current = null; await refresh()
  if (id && state.things.some(t => t.id === id)) goTo(id); else if (state.things.length) goTo(state.things[0].id, 'case'); else { goHome(); say(`Working in ${name}.`) }
}
async function loadCases() {
  const { cases } = await api('cases'), open = n => quiet(openCase(n))
  $('cases').replaceChildren(...cases.slice(0, 8).map(c => act(`${c.title || c.name}  (${c.size})`, () => open(c.name))))
  $('caselist').replaceChildren(...cases.map(c => {
    const r = el('div', 'caserow'), b = act('', () => open(c.name), 'thing'); b.append(el('span', 'v', c.title && c.title !== c.name ? `${c.title} (${c.name})` : c.name), el('span', 'src', `${c.size}, ${c.at}`)); r.append(b)
    if (c.name === state.case) r.append(act('Rename', () => { const i = el('input'); i.type = 'text'; i.value = c.name; i.setAttribute('aria-label', 'New name'); r.replaceChildren(i, act('Save', () => quiet(api('rename', { name: i.value }).then(async () => { about = null; graphOf = null; await refresh(); return loadCases() })))); i.focus() }))
    return r
  }))
}
$('newcase').onsubmit = ev => { ev.preventDefault(); const n = $('cname').value.trim(); if (n) { $('cname').value = ''; quiet(openCase(n).then(() => state.case === n || state.things.length ? 0 : api('about', { title: n }).then(refresh))) } }
$('other').onclick = () => { quiet(loadCases()); sure(false); $('casebox').showModal() }
// Deleting takes a second click, on a button that says what goes.
const sure = yes => { $('cdel').textContent = yes ? `Yes, delete ${state.case} and its reports` : 'Delete this case'; $('cdel').className = yes ? 'bad' : 'quiet'; $('cdel').dataset.sure = yes ? '1' : '' }
$('cdel').onclick = () => { if (!$('cdel').dataset.sure) return sure(true); const n = state.case; quiet(api('delete', { name: n }).then(async () => { $('casebox').close(); current = null; about = null; await refresh(); goHome(); say(`Deleted ${n}.`) })) }
$('cno').onclick = () => $('casebox').close()

// What changed on the things being watched, there when the window opens.
async function loadNews() {
  const n = await api('news'), box = $('news'); if (!n.watching) return box.replaceChildren()
  const s = part('What changed', `watching ${n.watching}`), b = act(n.checking ? 'Checking...' : 'Check now', () => quiet(api('check', {}).then(() => { say('Looking at everything you watch again.'); return loadNews() }))); b.disabled = n.checking
  if (!n.news.length) s.append(el('p', 'empty', 'Nothing yet.'))
  n.news.slice(0, 8).forEach(x => { const d = el('div', 'tie'), l = el('div'); l.append(act(x.value, () => quiet(search(x.id, $('q0')))), el('span', 'src', `  ${x.at}`)); d.append(l); x.what.slice(0, 6).forEach(w => d.append(el('div', 'src', w))); s.append(d) })
  s.append(b); box.replaceChildren(s); if (n.checking) setTimeout(() => { if (document.body.classList.contains('home')) quiet(loadNews()) }, 1500)
}

place('home'); quiet(loadCases()); quiet(loadNews()); quiet(refresh().then(() => { if (state.first) goTo(state.first) })); loop()
