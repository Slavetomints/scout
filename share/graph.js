// The case as a graph: drag, zoom, pick several, three layouts and your own. `on` is told when
// something is opened, picked, moved or right-clicked, and what to say.
function Graph(canvas, on) {
  let ctx = canvas.getContext('2d')
  const shapes = Object.fromEntries(Object.entries(PATHS).map(([k, d]) => [k, new Path2D(d)]))
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches
  const DARK = { back: '#1c1923', dot: '#27222f', line: '#4b4459', hot: '#7d5665', text: '#c9c2d4', loud: '#ebe6f0', words: '#968ea6', on: '#e0a5c3', mine: '#b8a6d9', ink: '#231f2c' }
  const PAPER = { back: '#fff', dot: '#fff', line: '#b3abc2', hot: '#c2476a', text: '#2b2438', loud: '#000', words: '#6b6380', on: '#a8246f', mine: '#6b35a0', ink: '#231f2c' }
  let ink = DARK, nodes = new Map(), edges = [], shown = [], lines = [], heat = 0, hidden = new Set(), chosen = new Set(), hover = null, moved = false, name = null, dirty = true, drag = null, band = null, wide = 0, high = 0
  const cam = { x: 0, y: 0, k: 1 }, R = n => n.size === 3 ? 21 : n.size === 2 ? 15 : 12
  const opt = { layout: 'loose', lone: true, commons: false, words: false, find: '' }
  const JUDGED = { malicious: ['#dd9aa2', '\u00d7'], suspicious: ['#d9c08f', '!'], benign: ['#9fc7aa', '\u2713'], unknown: ['#8f879e', '?'] }
  const changed = () => { dirty = true; if (on.pick) on.pick(me.picked) }
  let places = {}
  const me = { waiting: new Set(), top: 60, load, picture, get where() { return Object.fromEntries(shown.map(n => [n.id, [Math.round(n.x), Math.round(n.y)]])) }, get layout() { return opt.layout }, set, fit: refit, zoom, size, hide, show, pick, open, paper, get picked() { return shown.filter(n => chosen.has(n.id)) }, get hidden() { return hidden.size }, get shown() { return shown } }

  function load(g) {
    places = g.places || {}
    if (name !== g.name) { nodes = new Map(); hidden = new Set(); chosen = new Set(); moved = false; name = g.name }
    const old = nodes; nodes = new Map()
    g.nodes.forEach((n, i) => { nodes.set(n.id, Object.assign(old.get(n.id) || { x: null, y: null, vx: 0, vy: 0 }, n, { links: [], i })) })
    edges = g.edges.map(e => ({ ...e, a: nodes.get(e.a), b: nodes.get(e.b) })).filter(e => e.a && e.b && e.a !== e.b)
    edges.forEach(e => { e.a.links.push(e); e.b.links.push(e) })
    // New dots start beside whatever they came from.
    nodes.forEach(n => {
      if (n.x !== null) return
      const near = n.links.map(e => e.a === n ? e.b : e.a).find(m => m.x !== null), a = n.i * 2.4, r = near ? 60 : 26 * Math.sqrt(n.i + 1)
      n.x = (near ? near.x : 0) + Math.cos(a) * r; n.y = (near ? near.y : 0) + Math.sin(a) * r
    })
    hover = null; arrange(); if (chosen.size) changed()
  }
  function set(o) { const before = opt.find; Object.assign(opt, o); if (o.find !== undefined && o.find !== before) dirty = true; if (Object.keys(o).some(k => k !== 'find' && k !== 'words')) { moved = false; arrange() } dirty = true }
  function arrange() {
    const keep = n => !hidden.has(n.id) && (n.size === 3 || ((opt.commons || !n.common) && (opt.lone || n.links.length > 1 || n.hot)))
    shown = [...nodes.values()].filter(keep); const s = new Set(shown)
    lines = edges.filter(e => s.has(e.a) && s.has(e.b)); dirty = true
    shown.forEach(n => { n.to = null })
    if (opt.layout === 'yours') {
      // Everything you placed stays put; whatever is new since then sits beside what led to it.
      heat = 0; shown.forEach(n => { if (places[n.id]) { n.to = places[n.id].slice(); if (calm) { [n.x, n.y] = n.to; n.to = null } } }); if (!moved) fit()
    } else if (opt.layout === 'loose') { heat = Math.max(heat, 0.9); if (calm) settle() } else { (opt.layout === 'tree' ? tree : rings)(); if (!moved) fit() }
  }
  function settle() { while (heat) tick(); if (!moved) fit() }

  // Each dot sits one step further out than the one that led to it.
  function levels() {
    const lv = new Map(), roots = shown.filter(n => n.size === 3), q = roots.length ? roots.slice(0, 1) : shown.slice(0, 1); q.forEach(n => lv.set(n, 0))
    const near = new Map(shown.map(n => [n, []])); lines.forEach(e => { near.get(e.a).push(e.b); near.get(e.b).push(e.a) })
    const walk = () => { while (q.length) { const n = q.shift(); near.get(n).forEach(m => { if (!lv.has(m)) { lv.set(m, lv.get(n) + 1); q.push(m) } }) } }
    walk(); [...roots, ...shown].forEach(n => { if (!lv.has(n)) { lv.set(n, 0); q.push(n); walk() } })
    const cols = []; lv.forEach((l, n) => { (cols[l] ||= []).push(n) }); return cols.map(c => c || [])
  }
  // Beside whatever led there, so the lines cross as little as they can.
  const from = (n, prev) => { const p = n.links.map(e => e.a === n ? e.b : e.a).filter(m => prev.has(m)); return p.length ? p.reduce((a, m) => a + prev.get(m), 0) / p.length : 0 }
  function tree() {
    let prev = new Map(), x = 0
    levels().forEach(c => {
      c.sort((a, b) => from(a, prev) - from(b, prev)); const cols = Math.ceil(c.length / 26), per = Math.ceil(c.length / cols), now = new Map()
      c.forEach((n, i) => { const col = Math.floor(i / per), row = i % per, len = Math.min(per, c.length - col * per); n.to = [x + col * 190, (row - (len - 1) / 2) * 56 + (col % 2) * 28]; now.set(n, n.to[1]) })
      x += cols * 190 + 90; prev = now
    })
    glide()
  }
  function rings() {
    let prev = new Map(), r = 0
    levels().forEach((c, l) => {
      r = l ? Math.max(r + 150, c.length * 9.5) : c.length > 1 ? Math.max(70, c.length * 14) : 0
      c.sort((a, b) => from(a, prev) - from(b, prev)); const now = new Map()
      c.forEach((n, i) => { const a = i / c.length * Math.PI * 2; n.to = [Math.cos(a) * r, Math.sin(a) * r]; now.set(n, a) }); prev = now
    })
    glide()
  }
  function glide() { heat = 0; if (calm) shown.forEach(n => { [n.x, n.y] = n.to; n.to = null }) }

  function tick() {
    // The more there is, the more room it takes and the less it's pulled to the middle.
    const big = shown.filter(n => n.size === 3).length, crowd = Math.max(1, Math.sqrt(big / 12)), pull = heat / crowd
    for (const e of lines) {
      const dx = e.b.x - e.a.x, dy = e.b.y - e.a.y, d = Math.hypot(dx, dy) || 1, both = e.a.links.length > 1 && e.b.links.length > 1
      const f = (d - (e.a.size === 3 && e.b.size === 3 ? 280 : both ? 210 * crowd : 125)) * 0.045 * heat / d / (both ? crowd : 1)
      e.a.vx += dx * f; e.a.vy += dy * f; e.b.vx -= dx * f; e.b.vy -= dy * f
    }
    for (let i = 0; i < shown.length; i++) for (let j = i + 1; j < shown.length; j++) {
      const a = shown[i], b = shown[j]; let dx = b.x - a.x, dy = b.y - a.y, d2 = dx * dx + dy * dy
      if (d2 > 490000) continue
      if (d2 < 1) { dx = ((i * 7) % 5) / 5 - 0.5; dy = 0.5; d2 = 1 }
      // Never on top of each other, and big ones leave room for their names.
      const need = R(a) + R(b) + (a.size === 3 && b.size === 3 ? 46 : 12)
      if (d2 < need * need) { const d = Math.sqrt(d2), f = (need - d) / d * .16 * Math.min(1, heat * 3); a.vx -= dx * f; a.vy -= dy * f; b.vx += dx * f; b.vy += dy * f }
      const f = (a.size + b.size) * (a.size === 3 && b.size === 3 ? 3000 : 760) * heat / d2 / Math.sqrt(d2)
      a.vx -= dx * f; a.vy -= dy * f; b.vx += dx * f; b.vy += dy * f
    }
    for (const n of shown) {
      if (n.held) { n.vx = n.vy = 0; continue }
      n.vx = (n.vx - n.x * 0.0016 * pull) * 0.8; n.vy = (n.vy - n.y * 0.0022 * pull) * 0.8
      n.x += Math.max(-28, Math.min(28, n.vx)); n.y += Math.max(-28, Math.min(28, n.vy))
    }
    heat *= 0.985; if (heat < 0.02) heat = 0
  }
  function size() { const r = devicePixelRatio || 1, b = canvas.getBoundingClientRect(); if (!b.width) return; wide = b.width; high = b.height; canvas.width = Math.round(wide * r); canvas.height = Math.round(high * r); if (!moved) fit(); dirty = true }
  function fit() {
    if (!shown.length || !wide) return
    const at = n => n.to || [n.x, n.y], xs = shown.map(n => at(n)[0]), ys = shown.map(n => at(n)[1]), x0 = Math.min(...xs), x1 = Math.max(...xs), y0 = Math.min(...ys), y1 = Math.max(...ys)
    cam.k = Math.max(0.12, Math.min(1.35, (wide - Math.min(200, wide * .25)) / Math.max(1, x1 - x0), (high - me.top - 96) / Math.max(1, y1 - y0))); cam.x = -(x0 + x1) / 2; cam.y = -(y0 + y1) / 2 + (me.top / 2 - 8) / cam.k; dirty = true
  }
  function refit() { moved = false; fit() }

  function draw(r = devicePixelRatio || 1) {
    const find = opt.find.trim().toLowerCase(), hit = n => find && (n.label + ' ' + n.id).toLowerCase().includes(find)
    ctx.setTransform(r, 0, 0, r, 0, 0); ctx.clearRect(0, 0, wide, high); ctx.translate(wide / 2, high / 2); ctx.scale(cam.k, cam.k); ctx.translate(cam.x, cam.y)
    const near = hover, set = near && new Set([near, ...near.links.flatMap(e => [e.a, e.b])]), faded = n => (set && !set.has(n)) || (find && !hit(n))
    ctx.lineCap = 'butt'
    for (const e of lines) {
      const lit = near && (e.a === near || e.b === near); ctx.globalAlpha = set ? (lit ? 1 : 0.1) : find ? 0.15 : 0.75
      ctx.strokeStyle = lit ? ink.on : e.mine ? ink.mine : e.hot ? ink.hot : ink.line; ctx.lineWidth = (lit ? 2 : e.mine ? 2.2 : 1.2) / Math.sqrt(cam.k)
      const dx = e.b.x - e.a.x, dy = e.b.y - e.a.y, d = Math.hypot(dx, dy) || 1, ux = dx / d, uy = dy / d, bx = e.b.x - ux * (R(e.b) + 3), by = e.b.y - uy * (R(e.b) + 3), s = 6
      ctx.beginPath(); ctx.moveTo(e.a.x + ux * R(e.a), e.a.y + uy * R(e.a)); ctx.lineTo(bx, by); ctx.stroke()
      ctx.fillStyle = ctx.strokeStyle; ctx.beginPath(); ctx.moveTo(bx, by); ctx.lineTo(bx - ux * s - uy * s * .55, by - uy * s + ux * s * .55); ctx.lineTo(bx - ux * s + uy * s * .55, by - uy * s - ux * s * .55); ctx.fill()
    }
    const now = performance.now() / 300
    for (const n of shown) {
      const [shape, color] = look(n), q = R(n), done = n.size === 3
      ctx.globalAlpha = faded(n) ? 0.16 : 1
      ctx.beginPath(); ctx.arc(n.x, n.y, q, 0, 7); ctx.fillStyle = done ? color : ink.dot; ctx.fill(); ctx.lineWidth = 1.7; ctx.strokeStyle = color; ctx.stroke()
      ctx.save(); const k = q * 1.12 / 12; ctx.translate(n.x - 12 * k, n.y - 12 * k); ctx.scale(k, k); ctx.lineWidth = 1.9; ctx.lineCap = ctx.lineJoin = 'round'; ctx.strokeStyle = done ? ink.ink : color; ctx.stroke(shapes[shape]); ctx.restore()
      if (n.hot || chosen.has(n.id)) { ctx.beginPath(); ctx.arc(n.x, n.y, q + 4, 0, 7); ctx.lineWidth = 2.2; ctx.strokeStyle = chosen.has(n.id) ? ink.loud : '#dd9aa2'; ctx.stroke() }
      if (n.verdict && JUDGED[n.verdict]) { const [c, t] = JUDGED[n.verdict], x = n.x + q * .78, y = n.y - q * .78; ctx.beginPath(); ctx.arc(x, y, 7.5, 0, 7); ctx.fillStyle = c; ctx.fill(); ctx.lineWidth = 2; ctx.strokeStyle = ink.back; ctx.stroke(); ctx.fillStyle = ink.ink; ctx.font = '700 11px ui-sans-serif, system-ui, sans-serif'; ctx.textAlign = 'center'; ctx.fillText(t, x, y + 4) }
      if (me.waiting.has(n.id)) { ctx.beginPath(); ctx.arc(n.x, n.y, q + 5, now, now + 4); ctx.lineWidth = 2.5; ctx.strokeStyle = '#d9c08f'; ctx.stroke() }
    }
    // Names go on from the most to the least important, each only where there's room, and
    // the words on the lines get what's left.
    const taken = shown.map(n => [n.x - R(n), n.y - R(n), n.x + R(n), n.y + R(n), n]), dots = taken.length, crowded = shown.filter(n => n.size === 3).length > 14, free = (b, n) => !taken.some(o => o[4] !== n && o[0] < b[2] && o[2] > b[0] && o[1] < b[3] && o[3] > b[1])
    const loud = n => (n === near ? 9 : 0) + (hit(n) ? 5 : 0) + (chosen.has(n.id) ? 3 : 0) + n.size + (n.hot ? .5 : 0)
    ctx.globalAlpha = 1; ctx.textAlign = 'center'; ctx.lineJoin = 'round'
    const put = (t, x, y, color) => { ctx.lineWidth = 4 / Math.max(cam.k, .6); ctx.strokeStyle = ink.back; ctx.strokeText(t, x, y); ctx.fillStyle = color; ctx.fillText(t, x, y) }
    for (const n of shown.filter(n => !faded(n)).sort((a, b) => loud(b) - loud(a))) {
      const px = (n.size === 3 ? 13 : 11.5) / Math.max(cam.k, 0.6), t = middle(n.label, n === near ? 60 : 28); ctx.font = `${n.size === 3 ? 600 : 400} ${px}px ui-monospace, monospace`
      const y = n.y + R(n) + px + 3, half = ctx.measureText(t).width / 2 + 3, box = [n.x - half, y - px, n.x + half, y + px * .35, n]
      // What was looked up always gets its name, until there are so many that they'd cover each other.
      if (n !== near && (n.size < 3 ? !free(box, n) : crowded && taken.slice(dots).some(o => o[0] < box[2] && o[2] > box[0] && o[1] < box[3] && o[3] > box[1]))) continue
      taken.push(box); put(t, n.x, y, n.size === 3 ? ink.loud : ink.text)
    }
    const px = 11 / Math.max(cam.k, .7); ctx.font = `${px}px ui-sans-serif, system-ui, sans-serif`
    for (const e of lines) {
      const lit = near && (e.a === near || e.b === near)
      if (!lit && !(opt.words && cam.k > 0.4 && !set) && !(e.mine && cam.k > 0.55 && !set)) continue
      const x = (e.a.x + e.b.x) / 2, y = (e.a.y + e.b.y) / 2, t = middle(e.rel || '', 34), half = ctx.measureText(t).width / 2 + 2, box = [x - half, y - px, x + half, y + px * .35, e]
      if (!free(box, e)) continue
      taken.push(box); put(t, x, y, lit ? ink.on : e.mine ? ink.mine : ink.words)
    }
    if (band) { ctx.setTransform(r, 0, 0, r, 0, 0); ctx.strokeStyle = ink.on; ctx.fillStyle = '#e0a5c31c'; ctx.lineWidth = 1; const q = [band[0], band[1], band[2] - band[0], band[3] - band[1]]; ctx.fillRect(...q); ctx.strokeRect(...q) }
  }
  function frame() {
    if (canvas.offsetParent) {
      let going = false
      shown.forEach(n => { if (n.to) { going = true; n.x += (n.to[0] - n.x) * .16; n.y += (n.to[1] - n.y) * .16; if (Math.hypot(n.to[0] - n.x, n.to[1] - n.y) < .5) n.to = null } })
      if (heat) { tick(); going = true; if (!moved) fit() }
      if (dirty || going || me.waiting.size) { dirty = false; draw() }
    }
    requestAnimationFrame(frame)
  }

  const at = ev => { const b = canvas.getBoundingClientRect(); return [(ev.clientX - b.left - b.width / 2) / cam.k - cam.x, (ev.clientY - b.top - b.height / 2) / cam.k - cam.y] }
  const under = p => shown.filter(n => Math.hypot(n.x - p[0], n.y - p[1]) < R(n) + 5).sort((a, b) => Math.hypot(a.x - p[0], a.y - p[1]) - Math.hypot(b.x - p[0], b.y - p[1]))[0]
  canvas.onpointerdown = ev => {
    if (ev.button) return
    const b = canvas.getBoundingClientRect(); canvas.setPointerCapture(ev.pointerId); dirty = true
    if (ev.shiftKey) { band = [ev.clientX - b.left, ev.clientY - b.top, ev.clientX - b.left, ev.clientY - b.top]; return }
    const n = under(at(ev)); drag = { n, x: ev.clientX, y: ev.clientY, far: 0 }; if (n) n.held = true
  }
  canvas.onpointermove = ev => {
    const b = canvas.getBoundingClientRect()
    if (band) { band[2] = ev.clientX - b.left; band[3] = ev.clientY - b.top; dirty = true; return }
    if (!drag) { const h = under(at(ev)) || null; if (h !== hover) { hover = h; dirty = true } canvas.style.cursor = hover ? 'pointer' : 'grab'; return }
    const dx = ev.clientX - drag.x, dy = ev.clientY - drag.y; drag.far += Math.abs(dx) + Math.abs(dy); drag.x = ev.clientX; drag.y = ev.clientY
    if (drag.far < 4) return
    moved = dirty = true
    if (!drag.n) { cam.x += dx / cam.k; cam.y += dy / cam.k; return }
    (chosen.has(drag.n.id) ? me.picked : [drag.n]).forEach(n => { n.x += dx / cam.k; n.y += dy / cam.k; n.to = null })
    if (opt.layout === 'loose') heat = Math.max(heat, 0.12)
  }
  canvas.onpointerup = canvas.onpointercancel = ev => {
    dirty = true
    if (band) {
      const c = (x, y) => [(x - wide / 2) / cam.k - cam.x, (y - high / 2) / cam.k - cam.y], p = c(Math.min(band[0], band[2]), Math.min(band[1], band[3])), q = c(Math.max(band[0], band[2]), Math.max(band[1], band[3]))
      chosen = new Set(shown.filter(n => n.x > p[0] && n.x < q[0] && n.y > p[1] && n.y < q[1]).map(n => n.id)); band = null; changed()
      return
    }
    if (!drag) return
    if (drag.n) drag.n.held = false
    if (drag.far < 4) { chosen = ev.ctrlKey || ev.metaKey ? new Set(chosen) : new Set(); if (drag.n) chosen.has(drag.n.id) ? chosen.delete(drag.n.id) : chosen.add(drag.n.id); changed() } else if (drag.n && on.moved) on.moved()
    drag = null
  }
  canvas.onpointerleave = () => { if (!drag && hover) { hover = null; dirty = true } }
  canvas.ondblclick = ev => { const n = under(at(ev)); if (n) on.open([n]) }
  canvas.oncontextmenu = ev => { const n = under(at(ev)); if (!on.menu) return; ev.preventDefault(); if (n) { if (!chosen.has(n.id)) { chosen = new Set([n.id]); changed() } on.menu(n, me.picked, ev.clientX, ev.clientY) } }
  canvas.addEventListener('wheel', ev => { ev.preventDefault(); zoom(Math.exp(-ev.deltaY * 0.0015), at(ev)) }, { passive: false })
  canvas.onkeydown = ev => {
    const s = 60 / cam.k, go = { ArrowLeft: [s, 0], ArrowRight: [-s, 0], ArrowUp: [0, s], ArrowDown: [0, -s] }[ev.key]
    if (go) { cam.x += go[0]; cam.y += go[1]; moved = dirty = true; ev.preventDefault() }
    if (ev.key === '+' || ev.key === '=') zoom(1.2)
    if (ev.key === '-') zoom(1 / 1.2)
    if (ev.key === '0') refit()
    if (ev.key === 'Enter' && chosen.size) on.open(me.picked)
    if (ev.key === 'Escape') { chosen = new Set(); changed() }
  }
  function zoom(by, [x, y] = [-cam.x, -cam.y]) { moved = dirty = true; const k = Math.max(0.1, Math.min(5, cam.k * by)); cam.x += (x + cam.x) * (cam.k / k - 1); cam.y += (y + cam.y) * (cam.k / k - 1); cam.k = k }
  function hide(list) { list.forEach(n => hidden.add(n.id)); chosen = new Set(); arrange(); changed() }
  function show() { hidden = new Set(); arrange() }
  function pick(ids) { chosen = new Set(ids); changed() }
  function open() { on.open(me.picked) }
  // The whole thing as a picture, at twice the size, on the page's own background.
  function picture() {
    const shot = document.createElement('canvas'), keep = [ctx, wide, high, { ...cam }, hover, chosen], xs = shown.map(n => n.x), ys = shown.map(n => n.y)
    if (!shown.length) return Promise.resolve(null)
    wide = Math.min(2600, Math.max(700, Math.max(...xs) - Math.min(...xs) + 260)); high = Math.min(1900, Math.max(450, Math.max(...ys) - Math.min(...ys) + 170))
    const r = Math.max(2, devicePixelRatio || 1); shot.width = wide * r; shot.height = high * r; ctx = shot.getContext('2d'); hover = null; chosen = new Set()
    cam.k = Math.min((wide - 220) / Math.max(1, Math.max(...xs) - Math.min(...xs)), (high - 130) / Math.max(1, Math.max(...ys) - Math.min(...ys)), 1.35); cam.x = -(Math.min(...xs) + Math.max(...xs)) / 2; cam.y = -(Math.min(...ys) + Math.max(...ys)) / 2 - 10 / cam.k
    draw(r); ctx.globalCompositeOperation = 'destination-over'; ctx.setTransform(1, 0, 0, 1, 0, 0); ctx.globalAlpha = 1; ctx.fillStyle = ink.back; ctx.fillRect(0, 0, shot.width, shot.height)
    ;[ctx, wide, high] = keep; Object.assign(cam, keep[3]); [hover, chosen] = [keep[4], keep[5]]; dirty = true
    return new Promise(done => shot.toBlob(done, 'image/png'))
  }
  // Dark ink on white while it's being printed.
  function paper(yes) { ink = yes ? PAPER : DARK; if (heat) settle(); shown.forEach(n => { if (n.to) { [n.x, n.y] = n.to; n.to = null } }); size(); draw() }

  addEventListener('resize', size)
  requestAnimationFrame(frame)
  return me
}
