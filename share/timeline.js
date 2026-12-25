// When things happened: a line for each indicator, a mark for each date. Wheel zooms, drag
// moves, and marks too close to tell apart become one with a number on it.
function Lanes(box, on) {
  const NS = 'http://www.w3.org/2000/svg', DAY = 86400000, SIDE = 216, ROW = 36, TOP = 34
  const LOOKS = { made: ['made or first used', '#5a86d4'], active: ['seen active', '#af8a3a'], reported: ['reported', '#c8689c'] }
  const RANGES = [['Everything', 0], ['Last 5 years', 1826], ['Last year', 365], ['Last 90 days', 90], ['Last 30 days', 30]]
  const s = (tag, at, ...kids) => { const e = document.createElementNS(NS, tag); for (const k in at) e.setAttribute(k, at[k]); e.append(...kids); return e }
  const ms = d => Date.parse(d + 'T12:00:00Z'), iso = t => new Date(t).toISOString().slice(0, 10)
  let data = { lanes: [], events: [], together: [] }, from = 0, to = 1, wide = 800, off = new Set()
  const bar = el('div', 'lbar'), chart = el('div', 'lchart'), tip = el('div', 'ltip'); tip.hidden = true
  box.append(bar, chart, tip)

  const range = el('select'); range.setAttribute('aria-label', 'How far back'); RANGES.forEach(([t, d]) => { const o = el('option', '', t); o.value = d; range.append(o) })
  range.onchange = () => { const d = Number(range.value); if (d) { to = Date.now() + DAY * Math.max(1, d / 40); from = Date.now() - d * DAY } else all(); draw() }
  bar.append(range)
  for (const k in LOOKS) {
    const l = el('label'), c = el('input'); c.type = 'checkbox'; c.checked = true
    c.onchange = () => { c.checked ? off.delete(k) : off.add(k); draw() }
    const key = s('svg', { width: 16, height: 16, viewBox: '-8 -8 16 16', 'aria-hidden': 'true' }, mark(k, 5)); l.append(c, key, LOOKS[k][0]); bar.append(l)
  }

  // Shape says the same as color, for whoever can't tell the colors apart.
  function mark(kind, r) {
    const c = (LOOKS[kind] || ['', '#8f879e'])[1]
    if (kind === 'active') return s('circle', { r: r - .5, fill: 'var(--bg)', stroke: c, 'stroke-width': 2.4 })
    if (kind === 'reported') return s('path', { d: `M0 ${-r - 1}L${r + 1} 0L0 ${r + 1}L${-r - 1} 0Z`, fill: c, stroke: 'var(--bg)', 'stroke-width': 2, 'paint-order': 'stroke' })
    return s('circle', { r, fill: c, stroke: 'var(--bg)', 'stroke-width': 2, 'paint-order': 'stroke' })
  }
  function all() {
    const t = data.events.map(e => ms(e.on)); if (!t.length) return
    const a = Math.min(...t), b = Math.max(...t), pad = Math.max((b - a) * .04, 4 * DAY); from = a - pad; to = b + pad
  }
  // Ticks at round dates, as many as there's room for.
  function ticks() {
    const days = (to - from) / DAY, room = Math.max(2, Math.floor((wide - SIDE) / 92)), out = []
    const step = [1, 2, 7, 14].find(d => days / d <= room)
    if (step) { for (let t = Math.ceil(from / DAY) * DAY; t < to; t += step * DAY) out.push([t, new Date(t).toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' })]); return out }
    const months = [1, 2, 3, 6, 12, 24, 60, 120].find(m => days / 30.4 / m <= room) || 240, d = new Date(from)
    let y = d.getUTCFullYear(), m = months >= 12 ? 0 : Math.ceil((d.getUTCMonth() + 1) / months) * months; if (months >= 12) y = Math.ceil(y / (months / 12)) * (months / 12)
    for (let t; (t = Date.UTC(y, m, 1)) < to; m += months) if (t > from) { const n = new Date(t); out.push([t, months >= 12 ? String(n.getUTCFullYear()) : n.toLocaleDateString('en-US', { month: 'short', year: n.getUTCMonth() === 0 || !out.length ? 'numeric' : undefined, timeZone: 'UTC' })]) }
    return out
  }
  function show(list, x, y) {
    tip.replaceChildren(...list.slice(0, 9).map(e => { const d = el('div'), b = el('b', '', e.on); d.append(b, ' ' + e.what); if (e.detail) d.append(el('div', 'src', e.detail)); d.append(el('div', 'src', e.source)); return d }))
    if (list.length > 9) tip.append(el('div', 'src', `and ${list.length - 9} more`))
    tip.hidden = false; const b = box.getBoundingClientRect(), t = tip.getBoundingClientRect(); tip.style.left = Math.max(4, Math.min(x - b.left + 14, b.width - t.width - 6)) + 'px'
    const low = y - b.top + 16; tip.style.top = (y + 16 + t.height > innerHeight ? low - t.height - 30 : low) + 'px'
  }
  const hide = () => { tip.hidden = true }

  function draw() {
    wide = Math.max(480, chart.clientWidth || 800); const X = t => SIDE + (t - from) / (to - from) * (wide - SIDE - 14), high = TOP + data.lanes.length * ROW + 8
    const svg = s('svg', { width: wide, height: high, viewBox: `0 0 ${wide} ${high}`, role: 'group', 'aria-label': 'Timeline. The table below holds the same dates.' })
    ticks().forEach(([t, name]) => svg.append(s('line', { x1: X(t), x2: X(t), y1: TOP - 8, y2: high, stroke: 'var(--hair)' }), s('text', { x: X(t), y: 16, 'text-anchor': 'middle', class: 'ltick' }, name)))
    data.together.forEach(g => { const a = X(ms(g.from)), b = X(ms(g.to)); if (b < SIDE || a > wide) return; svg.append(s('rect', { x: Math.max(SIDE, a - 7), y: TOP - 8, width: Math.max(14, b - Math.max(a, SIDE - 7) + 14), height: high, fill: 'var(--purple)', opacity: .09, rx: 5 })) })
    data.lanes.forEach((lane, i) => {
      const y = TOP + i * ROW + ROW / 2, mine = data.events.filter(e => e.id === lane.id && !off.has(e.kind)).map(e => ({ ...e, x: X(ms(e.on)) }))
      svg.append(s('line', { x1: SIDE, x2: wide, y1: y, y2: y, stroke: 'var(--hair)' }))
      if (mine.length > 1) { const a = Math.max(SIDE, mine[0].x), b = Math.min(wide, mine.at(-1).x); if (b > a) svg.append(s('line', { x1: a, x2: b, y1: y, y2: y, stroke: 'var(--line)', 'stroke-width': 2 })) }
      const groups = []; mine.filter(e => e.x >= SIDE - 1 && e.x <= wide).forEach(e => { const g = groups.at(-1); g && e.x - g.x < 15 ? g.list.push(e) : groups.push({ x: e.x, list: [e] }) })
      groups.forEach(g => {
        const n = g.list.length, kinds = new Set(g.list.map(e => e.kind)), m = s('g', { transform: `translate(${g.x} ${y})`, tabindex: 0, role: 'img', 'aria-label': g.list.slice(0, 6).map(e => `${e.on} ${e.what}`).join(', '), class: 'lmark' }, s('circle', { r: 13, fill: 'transparent' }))
        if (n === 1) m.append(mark(g.list[0].kind, 5.5))
        else m.append(s('circle', { r: 9, fill: kinds.size === 1 ? LOOKS[[...kinds][0]][1] : 'var(--faint)', stroke: 'var(--bg)', 'stroke-width': 2 }), s('text', { y: 3.8, 'text-anchor': 'middle', class: 'lcount' }, String(n)))
        const at = () => { const b = m.getBoundingClientRect(); show(g.list, b.left + b.width / 2, b.top + b.height / 2) }
        m.onpointerenter = m.onfocus = at; m.onpointerleave = m.onblur = hide
        m.onclick = () => { if (!drag || drag.far < 4) on.open(lane) }; m.onkeydown = ev => { if (ev.key === 'Enter') on.open(lane) }
        svg.append(m)
      })
      svg.append(s('rect', { x: 0, y: y - ROW / 2, width: SIDE - 14, height: ROW, fill: 'var(--bg)' }))
      const name = s('g', { class: 'lname', tabindex: 0, role: 'link' }, s('title', {}, lane.label), s('rect', { x: 0, y: y - ROW / 2 + 3, width: SIDE - 18, height: ROW - 6, fill: 'transparent' })), ic = icon(lane)
      ic.setAttribute('x', 2); ic.setAttribute('y', y - 8); ic.setAttribute('width', 16); ic.setAttribute('height', 16); name.append(ic, s('text', { x: 26, y: y + 4.5 }, middle(lane.label, 23)))
      name.onclick = () => on.open(lane); name.onkeydown = ev => { if (ev.key === 'Enter') on.open(lane) }
      svg.append(name)
    })
    chart.replaceChildren(svg)
  }

  let drag = null
  chart.onpointerdown = ev => { if (!ev.button) drag = { x: ev.clientX, far: 0 } }
  addEventListener('pointermove', ev => { if (!drag || !ev.buttons) return; const by = ev.clientX - drag.x; drag.far += Math.abs(by); drag.x = ev.clientX; if (drag.far < 4) return; const t = by / (wide - SIDE) * (to - from); from -= t; to -= t; hide(); draw() })
  addEventListener('pointerup', () => setTimeout(() => { drag = null }))
  // Plain scrolling still scrolls the page once there's more than fits.
  chart.addEventListener('wheel', ev => {
    if (Math.abs(ev.deltaX) > Math.abs(ev.deltaY)) { ev.preventDefault(); const t = ev.deltaX / wide * (to - from); from += t; to += t; return draw() }
    if (!ev.ctrlKey && !ev.shiftKey && box.closest('main') && box.closest('main').scrollHeight > box.closest('main').clientHeight + 4 && data.lanes.length > 12) return
    ev.preventDefault(); const b = chart.getBoundingClientRect(), k = Math.exp((ev.deltaY || ev.deltaX) * .0014), at = from + Math.max(0, ev.clientX - b.left - SIDE) / (wide - SIDE) * (to - from)
    if ((to - from) * k < 6 * DAY || (to - from) * k > 60 * 366 * DAY) return
    from = at - (at - from) * k; to = at + (to - at) * k; draw()
  }, { passive: false })
  addEventListener('resize', () => { if (box.offsetParent) draw() })
  return { load(d) { const first = !data.lanes.length || JSON.stringify(d.events.map(e => e.on)) !== JSON.stringify(data.events.map(e => e.on)); data = d; if (first && range.value === '0') all(); draw() }, draw, near(a, b) { from = ms(a) - 10 * DAY; to = ms(b) + 10 * DAY; draw() } }
}
