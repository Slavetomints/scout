// What both pages draw with: elements, icons and colors for every kind of thing.
const $ = id => document.getElementById(id)
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e }
const PATHS = {
  globe: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M3 12h18M12 3c3.4 4 3.4 14 0 18M12 3c-3.4 4-3.4 14 0 18', server: 'M4 5h16v6H4zM4 13h16v6H4zM7.5 8h.01M7.5 16h.01', link: 'M10 14a4 4 0 0 0 6 0l3-3a4 4 0 0 0-6-6l-1 1M14 10a4 4 0 0 0-6 0l-3 3a4 4 0 0 0 6 6l1-1',
  onion: 'M12 3c1 4 7 6 7 11a7 7 0 0 1-14 0c0-5 6-7 7-11M12 8c.6 3 3 4 3 6.500a3 3 0 0 1-6 0c0-2.500 2.400-3.500 3-6.500', net: 'M12 4v4M12 8H6v4M12 8h6v4M4 12h4v4H4zM16 12h4v4h-4zM10 12h4v4h-4zM12 8v4', mail: 'M3 6h18v12H3zM3 7l9 6l9-6',
  file: 'M6 3h8l4 4v14H6zM14 3v4h4', coin: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M12 7v10M14.500 9.200c-1-1-5-1-5 .9c0 2.400 5 1.200 5 3.700c0 2-4 2.100-5.200.8', person: 'M12 4a4 4 0 1 0 0 8a4 4 0 1 0 0-8M4 21c0-5 4-7 8-7s8 2 8 7',
  shield: 'M12 3l8 3v6c0 5-4 8-8 9c-4-1-8-4-8-9V6zM12 8v5M12 16.500h.01', target: 'M12 4a8 8 0 1 0 0 16a8 8 0 1 0 0-16M12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6M12 1v4M12 19v4M1 12h4M19 12h4', term: 'M3 5h18v14H3zM7 9l3 3l-3 3M12 15h5',
  code: 'M8 7l-5 5l5 5M16 7l5 5l-5 5M13.500 5l-3 14', cloud: 'M7 18a4 4 0 0 1 0-8a5 5 0 0 1 9.600-1.500A4.700 4.700 0 0 1 17 18z', phone: 'M8 3h8v18H8zM11 18h2', print: 'M6 11a6 6 0 0 1 12 0v3M9 20c-1.500-3-1.500-6 0-9a3 3 0 0 1 6 0c0 4 0 6-1 9M12 11v5M4 15v-3', gem: 'M12 3l8 9l-8 9l-8-9z', paste: 'M8 4h8v3H8zM8 5H5v16h14V5h-3M8 12h8M8 16h5'
}
const ICONS = { url: 'link', domain: 'globe', onion: 'onion', ipv4: 'server', ipv6: 'server', ip_port: 'server', host_port: 'globe', cidr: 'net', asn: 'net', email: 'mail', name: 'person', cve: 'shield', weakness: 'shield', attack: 'target', paste: 'paste', fact: 'gem', ethtx: 'coin', crypto_transaction: 'coin', smart_contract: 'code', mac: 'print' }
const COINS = ['btc', 'ltc', 'doge', 'eth', 'trx', 'xmr', 'sol', 'crypto_wallet', 'ethtx', 'crypto_transaction', 'iban', 'bic']
const BY_GROUP = { network: ['print', '#a3b8dd'], file: ['file', '#9fc7aa'], host: ['term', '#d8a98f'], email: ['mail', '#9cc5d3'], cloud_identity: ['cloud', '#9cc5d3'], supply_chain_ai: ['code', '#d8a98f'], mobile_telecom: ['phone', '#9cc5d3'], actor: ['person', '#e0a5c3'], financial: ['coin', '#d9c08f'], context: ['shield', '#d8a98f'] }
const look = t => COINS.includes(t.type) ? ['coin', '#d9c08f'] : t.type === 'name' ? ['person', '#e0a5c3'] : t.type === 'fact' ? ['gem', '#b8a6d9'] : t.type === 'paste' ? ['paste', '#a49cb5'] : [ICONS[t.type] || (BY_GROUP[t.group] || ['gem'])[0], (BY_GROUP[t.group] || [0, '#a49cb5'])[1]]
const icon = t => { const [name, color] = look(t); const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg'); s.setAttribute('viewBox', '0 0 24 24'); s.setAttribute('class', 'icon'); s.setAttribute('aria-hidden', 'true'); s.style.color = color; const p = document.createElementNS(s.namespaceURI, 'path'); p.setAttribute('d', PATHS[name]); s.append(p); return s }
const middle = (s, n = 30) => s.length > n ? s.slice(0, Math.ceil(n / 2)) + '…' + s.slice(-Math.floor(n / 2) + 1) : s
const JUDGE = { malicious: ['×', 'bad'], suspicious: ['!', 'warn'], benign: ['✓', 'good'], unknown: ['?', 'dim'] }
const stamp = v => { const e = el('span', 'stamp ' + JUDGE[v][1], JUDGE[v][0]); e.title = v; e.setAttribute('role', 'img'); e.setAttribute('aria-label', `you said ${v}`); return e }
