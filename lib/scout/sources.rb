# frozen_string_literal: true

require 'erb'
require 'time'
require 'date'
require_relative 'report'
require_relative 'lists'
require_relative 'config'

module Scout
  # Everywhere scout looks. `where` says what looking gives away: :local reads a list that's
  # already here, :dns ends up at the domain's own name servers (by way of Google's resolver),
  # and a host name is a service that sees the question. Nothing here ever connects to the
  # indicator itself.
  Source = Struct.new(:id, :title, :types, :where, :key, :run) do
    def local? = where == :local
  end

  # One question to one source, and what it brings back.
  class Ask
    attr_reader :type, :value, :fetch, :lists, :config, :facts, :leads, :links, :about

    def initialize(source, type, value, fetch:, lists:, config:, about: nil)
      @source = source
      @type = type
      @value = value
      @fetch = fetch
      @lists = lists
      @config = config
      @about = about
      @facts = []
      @leads = []
      @links = []
    end

    def fact(label, value, tone: nil, tie: 0)
      v = Text.clean(value)
      @facts << Fact.new(label: label, value: v, source: @source, tone: tone, tie: tie, about: @about) unless v.empty?
    end

    # score: 5 a government or the crew itself, 3 a curated feed, 1 somebody's upload.
    def lead(name, kind, why, link: nil, score: 3)
      n = Text.clean(name)
      @leads << Lead.new(name: n, kind: kind, why: Text.clean(why), source: @source, link: link, score: score) unless n.empty?
    end

    def link(type, value, rel, note: nil, common: false, hot: false, tie: 2)
      v = Text.clean(value)
      @links << Link.new(type: type, value: v, rel: rel, source: @source, note: note && Text.clean(note), common: common, hot: hot, tie: tie) unless v.empty?
    end

    def get(url, **opts) = @fetch.json(url, **opts)
    def key(name) = @config.key(name)
    def esc(str) = ERB::Util.url_encode(str)
    def day(time) = time && (time.is_a?(Time) ? time : (Time.parse(time.to_s) rescue nil))&.strftime('%Y-%m-%d')
    def found? = [@facts, @leads, @links].any?(&:any?)
  end

  # What each source knows how to say.
  module Sources
    NET = %i[domain ipv4 ipv6].freeze
    # Providers so big that sharing one says nothing.
    COMMON_NS = /(?:cloudflare\.com|awsdns-\d+\.\w+(?:\.\w+)?|domaincontrol\.com|registrar-servers\.com|googledomains\.com|google\.com|azure-dns\.\w+|nsone\.net|ui-dns\.\w+|hostinger\.com|dns-parking\.com|wixdns\.net|squarespacedns\.com|gandi\.net|ovh\.net|name\.com|worldnic\.com|akam\.net|ultradns\.\w+|dnsmadeeasy\.com|digitalocean\.com|vercel-dns\.com|wordpress\.com|porkbun\.com|bodis\.com|sedoparking\.com|parkingcrew\.net)\z/i
    COMMON_MX = /(?:google\.com|googlemail\.com|outlook\.com|protonmail\.ch|zoho\.\w+|mimecast\.com|pphosted\.com|secureserver\.net|registrar-servers\.com|hostinger\.\w+|privateemail\.com|titan\.email|messagingengine\.com|icloud\.com|yandex\.net|cloudflare\.net|amazonaws\.com)\z/i
    MAILBOXES = %w[gmail.com googlemail.com outlook.com hotmail.com live.com yahoo.com proton.me protonmail.com pm.me icloud.com me.com aol.com gmx.com gmx.net
                   mail.com mail.ru yandex.ru yandex.com tutanota.com tuta.io zoho.com qq.com 163.com fastmail.com cock.li].freeze
    COUNTRY_SLD = %w[co com net org gov edu ac or ne go gob mil gen nom web in].freeze
    # Words that are also, somewhere, some family's name. In a tag they're just words.
    PLAIN_WORDS = %w[unknown trojan explorer ransom ransomware malware malicious virus worm backdoor phishing botnet loader stealer downloader dropper exploit hacker
                     spyware adware rootkit keylogger miner scanner crypter locker crypt fake test data security windows google microsoft android linux apple admin
                     encrypt guard python magic first noname artificialintelligence medium high critical chaos unlocked open zero hidden secret
                     command control payload script generic agent injector packed suspicious server client update service network domain system global
                     lucky anonymous legion ghost shadow phantom dragon black white cloud matrix alpha delta omega proxy tunnel anonymizer].to_set.freeze
    COIN_API = { btc: ['https://mempool.space', 'BTC'], ltc: ['https://litecoinspace.org', 'LTC'] }.freeze

    module_function

    # The part someone registered: evil.co.uk out of login.evil.co.uk.
    def registrable(domain)
      l = domain.split('.')
      return domain if l.size <= 2

      l.last(l[-1].length == 2 && COUNTRY_SLD.include?(l[-2]) ? 3 : 2).join('.')
    end

    # ---- lists on this machine ----------------------------------------------------------

    def ofac(q)
      return unless q.lists.sanctioned?(q.type, q.value)

      q.fact('sanctions', 'on the US Treasury sanctions list', tone: :bad)
      q.lead('OFAC sanctions', :sanction, 'the address itself is on the list', link: 'https://sanctionssearch.ofac.treas.gov/', score: 6)
    end

    def ransomwhere(q)
      r = q.lists.ransomwhere[q.value] or return
      family = r['family'] == 'Unlabeled' ? 'Unnamed ransomware' : r['family']
      q.fact('ransom payments', "reported to Ransomwhere, #{q.day(r['createdAt'])}", tone: :bad)
      q.lead(family, :ransomware, 'victims were told to pay this address', link: 'https://ransomwhe.re/', score: 5)
    end

    def tor(q)
      q.fact('tor', 'a Tor exit right now, so whoever used it could be anyone', tone: :warn) if q.lists.tor_exit?(q.value)
    end

    def spamhaus(q)
      row = q.type == :asn ? q.lists.dropped_asn(q.value.delete_prefix('AS').to_i) : q.lists.dropped(q.value)
      return unless row

      q.fact('spamhaus DROP', q.type == :asn ? 'the whole network is listed as run for crime' : "inside #{row['cidr']}, listed as run for crime (#{row['sblid']})", tone: :bad, tie: 2)
    end

    def feodo(q)
      r = q.lists.feodo(q.value) or return
      q.fact('botnet C2', "#{r['malware']} on port #{r['port']}, last online #{r['last_online']}", tone: :bad)
      q.lead(r['malware'], :malware, 'tracked as its command server', link: "https://feodotracker.abuse.ch/browse/host/#{q.value}/", score: 4)
    end

    def kev(q)
      r = q.lists.kev(q.value) or return
      q.fact('exploited', "yes, known since #{r['dateAdded']}, US agencies had until #{r['dueDate']}", tone: :bad)
      q.fact('ransomware use', 'known', tone: :bad) if r['knownRansomwareCampaignUse'] == 'Known'
      q.fact('product', "#{r['vendorProject']} #{r['product']}")
    end

    def lolbas(q)
      r = q.lists.lolbas(q.value) or return
      q.fact('ships with Windows', r['Description'])
      uses = (r['Commands'] || [])
      q.fact('abused to', uses.map { |c| c['Category'] }.uniq.join(', '), tone: :warn)
      uses.map { |c| c['MitreID'] }.compact.uniq.each { |t| q.link(:attack, t, 'abused this way', tie: 0) }
    end

    def vendor(q)
      first = q.value[0, 2].hex
      return q.fact('kind', 'made up by software (locally administered), so no maker', tone: :warn) unless (first & 2).zero?

      q.fact('made by', q.lists.vendor(q.value) || 'nobody on the IEEE list')
    end

    # Who runs an onion site, and what else they run. Nobody visits it.
    def crews(q)
      c = q.type == :onion ? q.lists.crew_of_onion(q.value) : q.lists.crew(q.value)
      return unless c

      sites = (c['locations'] || []).select { |l| l['fqdn'].to_s.end_with?('.onion') }
      page = "https://www.ransomware.live/group/#{q.esc(c['name'])}"
      if q.type == :onion
        site = sites.find { |l| q.value.end_with?(l['fqdn'].to_s.downcase) || l['fqdn'].to_s.downcase.end_with?(q.value) }
        kind = { 'DLS' => 'leak site', 'Chat' => 'negotiation chat', 'Admin' => 'admin panel' }.fetch(site&.dig('type').to_s, 'site')
        q.lead(c['name'], :ransomware, "listed as the crew's #{kind}", link: page, score: 5)
        q.fact('online', site['available'] ? 'yes, when last checked' : 'no, when last checked') if site
        q.link(:name, c['name'], 'the crew behind it', tie: 4)
      else
        q.fact('ransomware crew', c['description'].to_s.empty? ? 'tracked by ransomware.live' : c['description'])
      end
      sites.first(25).each { |l| q.link(:onion, l['fqdn'].downcase, "#{l['type'] == 'DLS' ? 'leak site' : 'site'} of #{c['name']}", note: l['available'] ? 'up' : 'down', tie: 4) }
      mine = q.lists.claims.select { |v| q.lists.plain(v['group']) == q.lists.plain(c['name']) }
      q.fact('recent claims', "#{mine.size} of the last #{q.lists.claims.size} on leak sites: #{mine.first(4).map { |v| Text.clean(v['victim']) }.join(', ')}") if mine.any?
    end

    # Whether a crew has named this domain as a victim lately.
    def claimed(q)
      base = registrable(q.value)
      q.lists.claims.select { |v| v['domain'].to_s.downcase.delete_prefix('www.') == base }.each do |v|
        q.fact('named as a victim', "by #{v['group']}, #{q.day(v['discovered'])} (their claim)", tone: :warn)
        q.link(:name, v['group'], 'claims to have hit it')
      end
    end

    def galaxy(q)
      found = q.type == :attack ? q.lists.entries.select { |e| e.id == q.value } : q.lists.names[q.lists.plain(q.value)]
      return suggest(q) if found.nil? || found.empty?

      # MITRE's entry has the relations, MISP's the aliases: say everything both know, once.
      main = found.max_by { |e| [e.text.length, e.also.size] }
      q.fact('known as', main.name, tie: 3)
      q.fact('kind', { crew: 'a crew', malware: 'malware', ransomware: 'ransomware', technique: 'a technique' }[main.kind])
      also = found.flat_map(&:also).uniq { |n| q.lists.plain(n) }.reject { |n| q.lists.plain(n) == q.lists.plain(main.name) }
      q.fact('also called', also.first(24).join(', '))
      q.fact('MITRE', found.map(&:id).compact.uniq.join(', '))
      q.fact('said to be from', found.map(&:country).compact.uniq.join(', '))
      q.fact('about', main.text.gsub(/\(Citation:[^)]*\)/, '').gsub(/\[([^\]]*)\]\([^)]*\)/, '\1').gsub(/<[^>]+>/, '')[0, 700])
      relations(q, found)
      found.flat_map(&:refs).uniq.select { |r| r.to_s.start_with?('https://') }.first(8).each { |r| q.link(:url, r, 'written up here', common: true, tie: 0) }
    end

    # Who uses what, both ways round.
    def relations(q, found)
      q.lists.entries if found.any?
      used = found.flat_map(&:uses).uniq.filter_map { |u| q.lists.by_uuid[u] }
      ids = found.map(&:uuid)
      users = q.lists.entries.select { |e| (e.uses & ids).any? }
      add = lambda do |e, rel|
        type, value = e.kind == :technique ? [:attack, e.id] : [:name, e.name]
        q.link(type, value, rel, note: e.kind == :technique ? e.name : e.kind.to_s, tie: 1)
      end
      used.sort_by { |e| [e.kind == :technique ? 1 : 0, e.name] }.each { |e| add[e, 'uses'] }
      users.sort_by { |e| [e.kind == :crew ? 0 : 1, e.name] }.first(60).each { |e| add[e, 'used by'] }
    end

    # Nothing by that name: what's close.
    def suggest(q)
      return if q.type == :attack

      want = q.lists.plain(q.value)
      return if want.length < 4

      near = q.lists.names.keys.select do |k|
        k.length > 3 && (k.include?(want) || (k.length - want.length).abs < 2 && DidYouMean::Levenshtein.distance(k, want) < (want.length > 6 ? 3 : 2))
      end
      near.sort_by! { |k| DidYouMean::Levenshtein.distance(k, want) }
      near.flat_map { |k| q.lists.names[k] }.uniq(&:name).first(12).each { |e| q.link(:name, e.name, 'close to that', note: e.kind.to_s, tie: 0) }
    end

    # ---- who registered it, where it lives -----------------------------------------------

    def rdap(q)
      kind = { domain: 'domain', asn: 'autnum' }.fetch(q.type, 'ip')
      what = q.type == :domain ? registrable(q.value) : q.value.delete_prefix('AS')
      r = q.get("https://rdap.org/#{kind}/#{what}", ttl: 6 * 3600, headers: { 'Accept' => 'application/rdap+json' })
      dates = (r['events'] || []).to_h { |e| [e['eventAction'], e['eventDate']] }
      return rdap_net(q, r, dates) unless q.type == :domain

      made = q.day(dates['registration'])
      age = made && (Date.today - Date.parse(made)).to_i
      q.fact('registered', "#{made}#{" (#{age} days ago)" if age && age < 730}", tone: age && age < 60 ? :warn : nil, tie: 2) if made
      q.fact('expires', q.day(dates['expiration']))
      entity(r, 'registrar') { |name| q.fact('registrar', name, tie: 0.5) }
      entity(r, 'registrant') { |name| q.fact('registrant', name, tie: 4) unless name.match?(/privacy|redacted|proxy|withheld|protect|not disclosed|data protected/i) }
      odd = (r['status'] || []).grep(/hold|pending delete|redemption/i)
      q.fact('status', odd.join(', '), tone: :warn) if odd.any?
    end

    def rdap_net(q, r, dates)
      q.fact('network', [r['handle'], r['name']].compact.uniq.join(' '), tie: 1)
      range = (r['cidr0_cidrs'] || []).map { |c| "#{c['v4prefix'] || c['v6prefix']}/#{c['length']}" }
      q.fact('range', range.first(4).join(', '))
      q.fact('country', r['country'])
      held = []
      entity(r, 'registrant') { |name| held << name unless name.match?(/-MNT\z/i) }
      held.uniq.first(2).each { |name| q.fact('held by', name, tie: 2) }
      q.fact('allocated', q.day(dates['registration']))
      range.first(2).each { |c| q.link(:cidr, c, 'inside', tie: 1) unless q.type == :cidr }
    end

    def entity(r, role)
      (r['entities'] || []).select { |e| (e['roles'] || []).include?(role) }.each do |e|
        name = (e.dig('vcardArray', 1) || []).find { |f| f[0] == 'fn' }&.last
        yield Text.clean(name) if name.is_a?(String) && !name.strip.empty?
      end
    end

    DNS_TYPES = { 1 => 'A', 2 => 'NS', 5 => 'CNAME', 6 => 'SOA', 12 => 'PTR', 15 => 'MX', 16 => 'TXT', 28 => 'AAAA' }.freeze

    # Google's resolver, told not to pass on any part of your address.
    def doh(q, name, type)
      r = q.get("https://dns.google/resolve?name=#{q.esc(name)}&type=#{type}&edns_client_subnet=0.0.0.0/0", ttl: 900)
      (r['Answer'] || []).filter_map { |a| [DNS_TYPES[a['type']], a['data'].to_s.delete_suffix('.')] if DNS_TYPES[a['type']] }
    rescue Fetch::Missing
      []
    end

    def dns(q)
      return ptr(q) unless q.type == :domain

      %w[A AAAA].flat_map { |t| doh(q, q.value, t) }.uniq.each do |t, v|
        next q.link(:domain, v.downcase, 'an alias for', tie: 4) if t == 'CNAME'

        shared = q.lists.cloudflare?(v)
        q.link(t == 'A' ? :ipv4 : :ipv6, v, 'resolves to', note: shared ? 'Cloudflare, so the real server is hidden' : nil, common: shared, tie: 5)
      end
      base = registrable(q.value)
      doh(q, base, 'NS').each { |t, v| q.fact('name server', v.downcase, tie: v.match?(COMMON_NS) ? 0.5 : 4) if t == 'NS' }
      doh(q, base, 'MX').each do |t, v|
        host = v.split[1].to_s.downcase
        next unless t == 'MX'

        host.empty? ? q.fact('mail', 'none, on purpose') : q.fact('mail server', host, tie: host.match?(COMMON_MX) ? 0.3 : 4)
      end
      txt(q, base)
      doh(q, base, 'SOA').each do |t, v|
        who = v.split[1].to_s.downcase.delete_suffix('.')
        q.fact('zone contact', who, tie: who.match?(COMMON_NS) ? 0 : 4) if t == 'SOA'
      end
    end

    # The tokens sites leave to prove they own an account somewhere are the same on every
    # domain that account verified, which makes them one of the better ties there is.
    def txt(q, base)
      doh(q, base, 'TXT').each do |t, v|
        next unless t == 'TXT'

        s = v.delete('"')
        if s.match?(/verif|\AMS=|\Aapple-domain|token|-site=/i) then q.fact('ownership token', s, tie: 5)
        elsif s.start_with?('v=spf1') then q.fact('sends mail as', s, tie: 1)
        else q.fact('txt', s[0, 200], tie: 2)
        end
      end
      doh(q, "_dmarc.#{base}", 'TXT').each do |_, v|
        v.scan(/mailto:([^,;!"\s]+@[^,;!"\s]+)/i).flatten.uniq.each { |m| q.fact('DMARC reports to', m.downcase, tie: m.downcase.end_with?(base) ? 0 : 2) }
      end
    end

    def ptr(q)
      doh(q, IPAddr.new(q.value).reverse, 'PTR').each { |t, v| q.link(:domain, v.downcase, 'calls itself', tie: 3) if t == 'PTR' }
    end

    def ripe(q)
      return ripe_asn(q) if q.type == :asn

      d = q.get("https://stat.ripe.net/data/prefix-overview/data.json?resource=#{q.esc(q.value)}&sourceapp=scout")['data']
      (d['asns'] || []).each do |a|
        q.fact('announced by', "AS#{a['asn']} #{a['holder']}", tie: 1)
        q.link(:asn, "AS#{a['asn']}", 'announced by', note: a['holder'], tie: 1)
      end
      q.fact('announced by', 'nobody right now', tone: :warn) if (d['asns'] || []).empty?
      abuse(q)
    end

    def ripe_asn(q)
      d = q.get("https://stat.ripe.net/data/as-overview/data.json?resource=#{q.value}&sourceapp=scout")['data']
      q.fact('held by', d['holder'], tie: 3)
      q.fact('announced', d['announced'] ? 'yes' : 'no, dark right now')
      nets = q.get("https://stat.ripe.net/data/announced-prefixes/data.json?resource=#{q.value}&sourceapp=scout").dig('data', 'prefixes') || []
      q.fact('networks', nets.size.to_s) if nets.any?
      nets.first(20).each { |n| q.link(:cidr, n['prefix'], 'announces', tie: 1) }
      abuse(q)
    end

    def abuse(q)
      c = q.get("https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=#{q.esc(q.value)}&sourceapp=scout").dig('data', 'abuse_contacts') || []
      q.fact('report abuse to', c.join(', '))
    end

    # Shodan's free summary of what's open.
    def internetdb(q)
      r = q.get("https://internetdb.shodan.io/#{q.value}", ttl: 6 * 3600)
      q.fact('open ports', (r['ports'] || []).join(', '))
      q.fact('tags', (r['tags'] || []).join(', '), tone: (r['tags'] || []).include?('c2') ? :bad : nil)
      vulns = r['vulns'] || []
      q.fact('vulnerable to', "#{vulns.size}, by software version#{": #{vulns.first(6).join(', ')}" if vulns.any?}", tone: :warn) if vulns.any?
      q.fact('runs', (r['cpes'] || []).map { |c| c.sub(%r{\Acpe:/?(?:2\.3:)?[aho]:}, '') }.first(8).join(', '))
      (r['hostnames'] || []).first(30).each { |h| q.link(:domain, h.downcase, 'has hosted', tie: 3) }
      vulns.first(10).each { |v| q.link(:cve, v, 'may be open to', tie: 0) }
    end

    def greynoise(q)
      r = q.get("https://api.greynoise.io/v3/community/#{q.value}", ttl: 6 * 3600)
      if r['riot'] then q.fact('harmless', "a known business service: #{r['name']}", tone: :good)
      elsif r['noise'] then q.fact('scanning the internet', "yes, #{r['classification']}#{", #{r['name']}" unless r['name'].to_s.casecmp?('unknown')}, last #{r['last_seen']}", tone: r['classification'] == 'malicious' ? :bad : :warn)
      else q.fact('scanning the internet', 'not seen doing it')
      end
    end

    # ---- what the web has seen of it -----------------------------------------------------

    def certs(q)
      r = q.get("https://api.certspotter.com/v1/issuances?domain=#{registrable(q.value)}&include_subdomains=true&expand=dns_names&expand=issuer", ttl: 6 * 3600)
      raise Fetch::Missing, 'nothing known' unless r.is_a?(Array) && r.any?

      q.fact('certificates', "#{r.size} current, first #{q.day(r.map { |c| c['not_before'] }.min)}")
      q.fact('issued by', r.filter_map { |c| c.dig('issuer', 'friendly_name') || c.dig('issuer', 'name') }.uniq.first(4).join(', '))
      r.filter_map { |c| c['pubkey_sha256'] }.uniq.first(8).each { |k| q.fact('certificate key', k, tie: 5) }
      base = registrable(q.value)
      names = r.flat_map { |c| c['dns_names'] || [] }.map { |n| n.downcase.delete_prefix('*.') }.uniq - [q.value]
      mine, others = names.partition { |n| n == base || n.end_with?(".#{base}") }
      others.first(40).each { |n| q.link(:domain, n, 'on the same certificate', tie: 4, common: r.any? { |c| (c['dns_names'] || []).include?(n) && c['dns_names'].size > 40 }) }
      mine.first(40).each { |n| q.link(:domain, n, 'same domain, in a certificate', tie: 1) }
    end

    # Certificates since the beginning, expired ones too. Slow, and down a lot.
    def crtsh(q)
      base = registrable(q.value)
      r = q.get("https://crt.sh/?q=#{q.esc(base)}&output=json", ttl: 86_400)
      raise Fetch::Missing, 'nothing known' unless r.is_a?(Array) && r.any?

      q.fact('first certificate', q.day(r.map { |c| c['not_before'].to_s }.reject(&:empty?).min), tie: 1)
      names = r.flat_map { |c| c['name_value'].to_s.split("\n") }.map { |n| n.downcase.delete_prefix('*.') }.uniq.reject { |n| n.include?('@') } - [q.value]
      names.select { |n| n.end_with?(".#{base}") || n == base }.sort.first(60).each { |n| q.link(:domain, n, 'same domain, in an old certificate', tie: 1) }
    end

    # Public scans other people asked for. Searching them doesn't start a new one.
    def urlscan(q)
      v = q.value.gsub(/(["\\])/, '\\\\\1')
      query = case q.type
              when :url then "page.url:\"#{v}\""
              when :ipv4, :ipv6 then "ip:\"#{v}\""
              when :asn then "asn:#{v}"
              when :file then "filename:\"#{v}\""
              when *IOC::HASHES then "hash:#{v}"
              else "domain:#{v}"
              end
      r = q.get("https://urlscan.io/api/v1/search/?q=#{q.esc(query)}&size=50", ttl: 1800)
      rows = r['results'] || []
      raise Fetch::Missing, 'nothing known' if rows.empty?

      own = rows.select { |x| urlscan_own?(q, x) }
      q.fact('web scans', "#{r['total']} in the last #{r['search_date_limit_days'] || 30} days, last #{q.day(rows.first.dig('task', 'time'))}")
      own.filter_map { |x| x.dig('page', 'title') }.map { |t| Text.clean(t) }.reject(&:empty?).uniq.first(4).each { |t| q.fact('page title', t, tie: t.match?(/\A(?:40\d|50\d|just a moment|not found|forbidden|index of|welcome|home|login|document)/i) ? 0 : 3) }
      q.fact('web server', own.filter_map { |x| x.dig('page', 'server') }.uniq.first(4).join(', '))
      urlscan_links(q, rows, own)
    end

    def urlscan_own?(q, row)
      host = row.dig('page', 'domain').to_s
      case q.type
      when :domain then host == q.value || host.end_with?(".#{q.value}")
      when :url, :ipv4, :ipv6 then q.type == :url || row.dig('page', 'ip') == q.value
      else false
      end
    end

    def urlscan_links(q, rows, own)
      own.each do |x|
        ip = x.dig('page', 'ip').to_s
        shared = !ip.empty? && q.lists.cloudflare?(ip)
        q.link(ip.include?(':') ? :ipv6 : :ipv4, ip, 'served from', note: x.dig('page', 'asnname'), common: shared, tie: 5) unless ip.empty? || ip == q.value
        host = x.dig('page', 'domain').to_s
        q.link(:domain, host, q.type == :domain ? 'same domain, scanned' : 'hosts', note: q.day(x.dig('task', 'time')), tie: q.type == :domain ? 1 : 3) if IOC.domain?(host) && host != q.value
      end
      return if %i[ipv4 ipv6 asn].include?(q.type) && own.any? # the rest only loaded something from there
      return if q.type == :domain && rows.size >= 50 && own.empty? # half the web talks to it

      (rows - own).filter_map { |x| x.dig('page', 'domain') }.uniq.select { |d| IOC.domain?(d) && d != q.value }.first(20).each do |d|
        q.link(:domain, d, IOC::HASHES.include?(q.type) || q.type == :file ? 'served this file' : 'a page that talks to it', tie: 2)
      end
    end

    def wayback(q)
      ask = ->(limit) { q.get("https://web.archive.org/cdx/search/cdx?url=#{q.esc(q.value)}&output=json&fl=timestamp,statuscode,original&limit=#{limit}", ttl: 86_400) }
      first = ask.call(1)[1] or raise Fetch::Missing, 'nothing known'
      last = ask.call(-1)[1] || first
      stamp = ->(t) { "#{t[0, 4]}-#{t[4, 2]}-#{t[6, 2]}" }
      q.fact('archived', "first #{stamp[first[0]]}, last #{stamp[last[0]]}")
      q.fact('see it safely', "https://web.archive.org/web/#{last[0]}/#{last[2]}")
    end

    # ---- what people say about it --------------------------------------------------------

    # OTX: reports ("pulses") anyone can publish. Some are vendors', plenty are somebody's
    # sandbox dumped whole, so a report counts for less the more indicators it lists.
    def otx(q)
      kind = { ipv4: 'IPv4', ipv6: 'IPv6', url: 'url', cve: 'cve' }[q.type] || (q.type == :domain ? (registrable(q.value) == q.value ? 'domain' : 'hostname') : 'file')
      head = q.config.key_set?('otx') ? { 'X-OTX-API-KEY' => q.key('otx') } : {}
      r = q.get("https://otx.alienvault.com/api/v1/indicators/#{kind}/#{q.esc(q.value)}/general", ttl: 6 * 3600, headers: head)
      pulses = r.dig('pulse_info', 'pulses') || []
      total = r.dig('pulse_info', 'count').to_i
      q.fact('reports on OTX', total >= 50 ? '50 or more' : total.to_s, tone: total.positive? ? :warn : nil) if total.positive?
      notes = (r['validation'] || []).map { |v| v['message'].to_s }.uniq
      fine = notes.any? { |n| n.match?(/whitelist|known false/i) }
      notes.each { |n| q.fact('OTX notes', n, tone: n.match?(/whitelist|known false|rank/i) ? :good : nil) }
      weigh = ->(p) { p['indicator_count'].to_i.zero? ? 0.3 : 1.0 / (1 + Math.log10(p['indicator_count'])) }
      pulses.sort_by { |p| [-weigh[p], p['created'].to_s] }.first(5).each do |p|
        q.fact('report', "#{p['name']} (#{p.dig('author', 'username')}, #{q.day(p['created'])}, #{p['indicator_count']} indicators)", tie: 1 + 3 * weigh[p])
      end
      # Everybody's sandbox talks to the popular sites, so reports naming one mean nothing.
      otx_leads(q, pulses, weigh) unless fine
      return if head.empty? || !%w[domain hostname IPv4 IPv6].include?(kind)

      (q.get("https://otx.alienvault.com/api/v1/indicators/#{kind}/#{q.esc(q.value)}/passive_dns", ttl: 6 * 3600, headers: head)['passive_dns'] || []).first(40).each do |d|
        type, value = q.type == :domain ? [d['address'].to_s.include?(':') ? :ipv6 : :ipv4, d['address']] : [:domain, d['hostname']]
        ok = type == :domain ? IOC.domain?(value.to_s) : (IPAddr.new(value) rescue nil)
        q.link(type, value, q.type == :domain ? 'used to resolve to' : 'has hosted', note: "#{q.day(d['first'])} to #{q.day(d['last'])}", common: type != :domain && q.lists.cloudflare?(value), tie: 4) if ok
      end
    end

    # The entry a name answers to, and the entry's own spelling of it. "WannaCry Ransomware
    # Group" is still WannaCry. A tag has to be a crew or a family: hundreds of forgotten
    # ransomware strains are named after ordinary words.
    def who(q, name, tag: false)
      tries = [name, name.sub(/\s+(?:ransomware|malware|apt)?\s*(?:group|gang|team|actors?|crew)?\z/i, '')]
      tries.each do |n|
        k = q.lists.plain(n)
        next if k.length < 5 && !k.match?(/\d/) || k.length < 4 || PLAIN_WORDS.include?(k)

        e = q.lists.names[k]&.find { |x| x.kind != :technique && !(tag && x.kind == :ransomware) } or next
        return [[e.name, *e.also].find { |a| q.lists.plain(a) == k } || e.name, e.kind]
      end
      nil
    end

    # Malware names that are ordinary words too (rogue, photo, spaceship).
    WORDS = File.read(File.expand_path('../../share/words.txt', __dir__)).split.to_set.freeze
    SAYS_SO = /\A(?:ransom|malware|stealer|infostealer|loader|rat\z|bot|backdoor|trojan|banker|wiper|c2|beacon|implant|spyware|worm|group|gang|apt)/i

    # Who a report's title names. Titles are full of ordinary words, so an ordinary one only
    # counts when the next word says it's malware, and a strain when that word is ransomware.
    def titled(q, title)
      words = Text.clean(title).scan(/[\p{L}\p{N}][\p{L}\p{N}'-]*/)
      found = {}
      3.downto(1) do |size|
        words.each_cons(size).with_index do |some, i|
          after = words[i + size].to_s
          next if some.any? { |w| found[w] } || (size == 1 && (some[0].match?(/\A\p{Ll}+\z/) || WORDS.include?(some[0].downcase)) && !after.match?(SAYS_SO))

          hit = who(q, some.join(' '), tag: !after.match?(/\Aransom/i)) or next
          some.each { |w| found[w] = hit }
        end
      end
      found.values.uniq
    end

    # The names in those reports that a real crew or family answers to, by how many say so.
    def otx_leads(q, pulses, weigh)
      votes = Hash.new { |h, k| h[k] = { by: Set.new, score: 0.0 } }
      pulses.each_with_index do |p, i|
        said = [[p['adversary'], 3], *(p['malware_families'] || []).map { |m| [m['display_name'] || m['id'], 1] }]
        said += (p['tags'] || []).map { |t| [t, 0.5] } unless q.type == :cve # a CVE is in every roundup
        said.filter_map do |n, much|
          name = Text.clean(n)
          found = who(q, name, tag: much < 1)
          found ||= [name, :crew] if much == 3 && name.length.between?(3, 40) && !name.match?(/\A(?:unknown|unattributed|various|none|n\/a)\b/i) && !PLAIN_WORDS.include?(q.lists.plain(name))
          [found, much] if found
        end.concat(q.type == :cve ? [] : titled(q, p['name'].to_s).map { |f| [f, 1] }).group_by(&:first).each do |named, list|
          votes[named][:by] << i
          votes[named][:score] += list.map(&:last).max * weigh[p]
        end
      end
      one_name_each(q, votes).each { |v| v[:n] = v[:by].size }.sort_by { |v| -v[:score] }.first(6).each do |v|
        name, kind = v[:name]
        next if v[:score] < 0.15 || (v[:n] < pulses.size * 0.05 && v[:score] < 1)

        q.lead(name, kind, "#{v[:n]} of #{pulses.size} OTX report#{'s' unless pulses.size == 1} name#{'s' if v[:n] == 1} it",
               link: "https://otx.alienvault.com/browse/global/pulses?q=#{q.esc(q.value)}", score: [1 + v[:score] / 2, 3].min)
      end
    end

    # WanaCrypt0r, WannaCrypt and WannaCry are one thing, so their votes count together under
    # whichever name got most. Crews stay apart: their aliases are half guesses.
    def one_name_each(q, votes)
      votes.sort_by { |_, v| -v[:score] }.each_with_object([]) do |((name, kind), v), out|
        mine = kind == :crew ? [q.lists.plain(name)] : (q.lists.names[q.lists.plain(name)] || []).reject { |e| %i[crew technique].include?(e.kind) }.flat_map { |e| [e.name, *e.also] }.map { |n| q.lists.plain(n) } | [q.lists.plain(name)]
        same = kind != :crew && out.find { |o| o[:name][1] != :crew && (o[:keys] & mine).any? }
        next out << { name: [name, kind], keys: mine, by: v[:by].dup, score: v[:score] } unless same

        same[:keys] |= mine
        same[:score] += v[:score] * (v[:by] - same[:by]).size / v[:by].size
        same[:by] |= v[:by]
      end
    end

    def virustotal(q)
      path = case q.type
             when :domain then "domains/#{q.value}"
             when :ipv4, :ipv6 then "ip_addresses/#{q.value}"
             when :url then "urls/#{[q.value].pack('m0').tr('+/', '-_').delete('=')}"
             else "files/#{q.value}"
             end
      a = q.get("https://www.virustotal.com/api/v3/#{path}", ttl: 6 * 3600, headers: { 'x-apikey' => q.key('virustotal') }).dig('data', 'attributes') || {}
      s = a['last_analysis_stats'] || {}
      bad = s['malicious'].to_i + s['suspicious'].to_i
      q.fact('VirusTotal', "#{bad} of #{s.values.sum} say it's bad", tone: bad > 3 ? :bad : bad.positive? ? :warn : :good) if s.any?
      q.fact('type', a['type_description'])
      q.fact('size', "#{a['size']} bytes") if a['size']
      q.fact('names', (a['names'] || []).first(6).join(', '))
      q.fact('first seen', q.day(Time.at(a['first_submission_date']))) if a['first_submission_date']
      q.fact('signed by', a.dig('signature_info', 'signers'), tie: 3)
      label = a.dig('popular_threat_classification', 'suggested_threat_label')
      q.lead(label, :malware, "what VirusTotal's engines mostly call it", score: 3) if label
      %w[md5 sha1 sha256].each { |h| q.link(h.to_sym, a[h], 'the same file') if a[h] && a[h] != q.value }
    end

    # abuse.ch's three collections, one free key: indicators, malware URLs, samples.
    def abusech(q)
      head = { 'Auth-Key' => q.key('abusech') }
      hash = IOC::HASHES.include?(q.type)
      t = q.get('https://threatfox-api.abuse.ch/api/v1/', headers: head, json: hash ? { query: 'search_hash', hash: q.value } : { query: 'search_ioc', search_term: q.value })
      (t['data'].is_a?(Array) ? t['data'] : []).first(20).each do |d|
        q.fact('ThreatFox', "#{d['threat_type']}, #{d['confidence_level']}% sure, #{q.day(d['first_seen'])}", tone: :bad)
        q.lead(d['malware_printable'], :malware, "ThreatFox, #{d['confidence_level']}% sure", link: 'https://threatfox.abuse.ch/', score: 3 + d['confidence_level'].to_i / 100.0) unless d['malware_printable'].to_s =~ /unknown/i
      end
      hash ? bazaar(q, head) : urlhaus(q, head)
    end

    def urlhaus(q, head)
      r = q.type == :url ? q.get('https://urlhaus-api.abuse.ch/v1/url/', headers: head, form: { 'url' => q.value }) : q.get('https://urlhaus-api.abuse.ch/v1/host/', headers: head, form: { 'host' => q.value })
      return unless r['query_status'] == 'ok'

      q.fact('URLhaus', q.type == :url ? "#{r['threat']}, #{r['url_status']}, since #{q.day(r['date_added'])}" : "#{r['url_count']} malware URLs, since #{q.day(r['firstseen'])}", tone: :bad)
      (r['urls'] || []).first(15).each { |u| q.link(:url, u['url'], 'served malware at', note: (u['tags'] || []).join(' ')) }
      (r['payloads'] || []).first(15).each { |p| q.link(:sha256, p['response_sha256'], 'handed out', note: p['signature'], hot: true, tie: 4) }
    end

    def bazaar(q, head)
      r = q.get('https://mb-api.abuse.ch/api/v1/', headers: head, form: { 'query' => 'get_info', 'hash' => q.value })
      d = r['query_status'] == 'ok' && r['data']&.first or return
      q.fact('MalwareBazaar', "#{d['file_name']}, #{d['file_type']}, #{d['file_size']} bytes, #{q.day(d['first_seen'])}", tone: :bad)
      q.fact('arrived by', d['delivery_method'])
      q.fact('tags', (d['tags'] || []).join(', '))
      q.fact('YARA', (d['yara_rules'] || []).map { |y| y['rule_name'] }.first(10).join(', '), tie: 1)
      q.lead(d['signature'], :malware, 'MalwareBazaar calls it that', link: "https://bazaar.abuse.ch/sample/#{d['sha256_hash']}/", score: 4) if d['signature']
      { md5: 'md5_hash', sha1: 'sha1_hash', sha256: 'sha256_hash' }.each { |t, k| q.link(t, d[k], 'the same file') if d[k] && d[k] != q.value }
    end

    # Files that shipped with something: an operating system, a package, a known collection.
    def hashlookup(q)
      r = q.get("https://hashlookup.circl.lu/lookup/#{q.type}/#{q.value}", ttl: 86_400)
      bad = r['KnownMalicious']
      q.fact('known file', bad ? "yes, as malware (#{bad})" : [r['FileName'], r['ProductCode'].is_a?(Hash) ? r.dig('ProductCode', 'ProductName') : nil, r['source']].compact.join(', '), tone: bad ? :bad : :good)
      { md5: 'MD5', sha1: 'SHA-1', sha256: 'SHA-256' }.each { |t, k| q.link(t, r[k].downcase, 'the same file', tie: 5) if r[k] && r[k].downcase != q.value }
    end

    # ---- vulnerabilities -----------------------------------------------------------------

    def cve(q)
      r = q.get("https://cve.circl.lu/api/cve/#{q.value}", ttl: 6 * 3600)
      cna = r.dig('containers', 'cna') or raise Fetch::Missing, 'nothing known'
      q.fact('what', cna['title'] || (cna['descriptions'] || []).find { |d| d['lang'].to_s.start_with?('en') }&.dig('value').to_s[0, 400])
      q.fact('published', q.day(r.dig('cveMetadata', 'datePublished')))
      all = [cna, *(r.dig('containers', 'adp') || [])]
      score = all.flat_map { |c| c['metrics'] || [] }.flat_map(&:values).grep(Hash).select { |m| m['baseScore'] }.max_by { |m| m['version'].to_s }
      q.fact('severity', "#{score['baseScore']} #{score['baseSeverity'].to_s.downcase}", tone: score['baseScore'].to_f >= 9 ? :bad : :warn) if score
      q.fact('affects', all.flat_map { |c| c['affected'] || [] }.map { |a| a['product'].to_s.downcase.start_with?(a['vendor'].to_s.downcase) ? a['product'].to_s : [a['vendor'], a['product']].compact.reject { |x| x == 'n/a' }.join(' ') }.reject(&:empty?).uniq.first(6).join(', '))
      q.fact('weakness', all.flat_map { |c| c['problemTypes'] || [] }.flat_map { |p| p['descriptions'] || [] }.map { |d| d['description'] }.compact.uniq.first(3).join(', '))
      all.flat_map { |c| c['references'] || [] }.map { |x| x['url'] }.select { |u| u.to_s.start_with?('https://') }.uniq.first(8).each { |u| q.link(:url, u, 'written up here', common: true, tie: 0) }
    end

    def epss(q)
      d = q.get("https://api.first.org/data/v1/epss?cve=#{q.value}", ttl: 86_400)['data']&.first or raise Fetch::Missing, 'nothing known'
      p = d['epss'].to_f * 100
      q.fact('odds of attack', "#{p.round(1)}% in the next 30 days, higher than #{(d['percentile'].to_f * 100).round(1)}% of all CVEs", tone: p > 50 ? :bad : p > 5 ? :warn : nil)
    end

    # ---- money ---------------------------------------------------------------------------

    def money(amount, unit)
      n = amount.abs >= 1 ? format('%.2f', amount) : format('%.6f', amount).sub(/0+\z/, '').sub(/\.\z/, '')
      "#{n.sub(/\A(\d+)/) { |d| d.reverse.scan(/\d{1,3}/).join(',').reverse }} #{unit}"
    end

    # Bitcoin and Litecoin. Coins spent in one transaction were almost always signed by one
    # owner, so those addresses are the best lead a chain gives, unless it was a CoinJoin,
    # which exists to break exactly that.
    def utxo(q)
      base, unit = COIN_API.fetch(q.type)
      a = q.get("#{base}/api/address/#{q.value}", ttl: 600)
      s = %w[chain_stats mempool_stats].map { |k| a[k] || {} }
      sum = ->(k) { s.sum { |x| x[k].to_i } }
      count = sum['tx_count']
      return q.fact('activity', 'never used') if count.zero?

      usd = q.type == :btc ? (q.get('https://mempool.space/api/v1/prices', ttl: 3600)['USD'] rescue nil) : nil
      worth = ->(sats) { money(sats / 1e8, unit) + (usd ? " ($#{money(sats / 1e8 * usd, '').strip.sub(/\.\d+\z/, '')} today)" : '') }
      got = sum['funded_txo_sum']
      out = sum['spent_txo_sum']
      q.fact('received', worth[got])
      q.fact('sent', worth[out])
      q.fact('holds', worth[got - out], tone: got - out > 1e8 ? :warn : nil)
      txs = q.get("#{base}/api/address/#{q.value}/txs", ttl: 600)
      times = txs.filter_map { |t| t.dig('status', 'block_time') }
      q.fact('transactions', count.to_s)
      q.fact('last active', q.day(Time.at(times.max))) if times.any?
      q.fact('first active', "#{'before ' if count > txs.size}#{q.day(Time.at(times.min))}") if times.any?
      flows = utxo_flows(txs, q.value)
      q.fact('mixing', "#{flows[:joins]} of the last #{txs.size} look like CoinJoins", tone: :warn) if flows[:joins].positive?
      wallets(q, flows[:with], 'spent together with', unit, tie: 5) { |v| "#{v} time#{'s' if v > 1}" }
      wallets(q, flows[:to], 'paid', unit, tie: 3) { |v| money(v / 1e8, unit) }
      wallets(q, flows[:from], 'paid by', unit, tie: 3) { |v| money(v / 1e8, unit) }
    end

    def utxo_flows(txs, me)
      f = { with: Hash.new(0), to: Hash.new(0), from: Hash.new(0), joins: 0 }
      txs.each do |t|
        ins = Hash.new(0)
        (t['vin'] || []).each { |i| (p = i['prevout']) && p['scriptpubkey_address'] && ins[p['scriptpubkey_address']] += p['value'].to_i }
        outs = Hash.new(0)
        (t['vout'] || []).each { |o| o['scriptpubkey_address'] && outs[o['scriptpubkey_address']] += o['value'].to_i }
        join = ins.size >= 3 && (t['vout'] || []).map { |o| o['value'] }.tally.values.max.to_i >= 3
        f[:joins] += 1 if join
        if ins.key?(me)
          (ins.keys - [me]).each { |a| f[:with][a] += 1 } unless join
          outs.each { |a, v| f[:to][a] += v unless ins.key?(a) || join }
        elsif outs.key?(me)
          # Who paid is whoever signed; the biggest input stands for them.
          payer = ins.max_by(&:last)&.first
          f[:from][payer] += outs[me] if payer && !join
        end
      end
      f
    end

    # The counterparties, biggest first, each one checked against the known-bad lists here.
    def wallets(q, flows, rel, _unit, tie:, type: q.type)
      ranked = flows.sort_by { |_, v| -v }
      known = ranked.first(400).filter_map { |a, _| (k = q.lists.known_wallet(type, a)) && [a, k] }.to_h
      (ranked.select { |a, _| known[a] } + ranked.reject { |a, _| known[a] }).first(25).each do |a, v|
        q.link(type, a, rel, note: [yield(v), known[a]].compact.join(', '), hot: !known[a].nil?, tie: tie)
      end
      known.values.tally.each { |what, n| q.fact('money trail', "#{rel} #{n} address#{'es' if n > 1}: #{what}", tone: :bad) }
    end

    def ethereum(q)
      return unless q.value.match?(/\A0x\h{40}\z/)

      base = 'https://api.ethplorer.io'
      a = q.get("#{base}/getAddressInfo/#{q.value}?apiKey=freekey", ttl: 1800)
      usd = a.dig('ETH', 'price', 'rate')
      eth = a.dig('ETH', 'balance').to_f
      q.fact('holds', money(eth, 'ETH') + (usd ? " ($#{money(eth * usd, '').strip.sub(/\.\d+\z/, '')} today)" : ''))
      # Only tokens with a market price: the rest are mostly spam sent to be noticed.
      real = (a['tokens'] || []).select { |t| t.dig('tokenInfo', 'price').is_a?(Hash) }
      tokens = real.map { |t| [t['balance'].to_f / 10**t.dig('tokenInfo', 'decimals').to_i, t['tokenInfo']] }.sort_by { |n, i| -n * i.dig('price', 'rate').to_f }
      q.fact('tokens', tokens.reject { |n, _| n < 0.000001 }.first(6).map { |n, i| money(n, Text.clean(i['symbol'])) }.join(', '))
      if (c = a['contractInfo'])
        q.fact('kind', 'a contract')
        q.link(:eth, c['creatorAddress'].downcase, 'created by', tie: 5) if c['creatorAddress']
      end
      flows = { to: Hash.new(0), from: Hash.new(0) }
      txs = q.get("#{base}/getAddressTransactions/#{q.value}?apiKey=freekey&limit=100&showZeroValues=0", ttl: 1800)
      txs = [] unless txs.is_a?(Array)
      times = txs.map { |t| t['timestamp'] }.compact
      q.fact('last active', q.day(Time.at(times.max))) if times.any?
      txs.each { |t| eth_flow(flows, q.value, t['from'], t['to'], t['value'].to_f) if t['success'] != false }
      wallets(q, flows[:to], 'paid', 'ETH', tie: 3) { |v| money(v, 'ETH') }
      wallets(q, flows[:from], 'paid by', 'ETH', tie: 3) { |v| money(v, 'ETH') }
      ops = q.get("#{base}/getAddressHistory/#{q.value}?apiKey=freekey&limit=100&type=transfer", ttl: 1800)['operations'] || []
      token_flows(q, ops.select { |o| o.dig('tokenInfo', 'price').is_a?(Hash) }.map { |o| [o['from'], o['to'], o['value'].to_f / 10**o.dig('tokenInfo', 'decimals').to_i, o.dig('tokenInfo', 'symbol')] })
    end

    def eth_flow(flows, me, from, to, value)
      from = from.to_s.downcase
      to = to.to_s.downcase
      return if from == to || value <= 0

      flows[:to][to] += value if from == me && !to.empty?
      flows[:from][from] += value if to == me && !from.empty?
    end

    # Token transfers, one coin at a time so the amounts mean something.
    def token_flows(q, moves)
      moves.group_by { |m| Text.clean(m[3]) }.sort_by { |_, l| -l.size }.first(3).each do |sym, list|
        flows = { to: Hash.new(0), from: Hash.new(0) }
        me = q.type == :eth ? q.value : nil
        list.each do |from, to, n, _|
          if me then eth_flow(flows, me, from, to, n)
          elsif n.positive?
            flows[:to][to] += n if from == q.value && to != q.value
            flows[:from][from] += n if to == q.value && from != q.value
          end
        end
        # Dust from strangers is bait: a lookalike address hoping to be copied.
        flows[:from].delete_if { |_, v| v < 0.01 }
        wallets(q, flows[:to], "sent #{sym} to", sym, tie: 3) { |v| money(v, sym) }
        wallets(q, flows[:from], "got #{sym} from", sym, tie: 3) { |v| money(v, sym) }
      end
    end

    def ethereum_tx(q)
      t = q.get("https://api.ethplorer.io/getTxInfo/#{q.value}?apiKey=freekey", ttl: 86_400)
      q.fact('when', Time.at(t['timestamp']).strftime('%Y-%m-%d %H:%M')) if t['timestamp']
      q.fact('moved', money(t['value'].to_f, 'ETH'))
      q.fact('worked', t['success'] ? 'yes' : 'no, it failed')
      q.link(:eth, t['from'].to_s.downcase, 'sent by', tie: 4)
      q.link(:eth, t['to'].to_s.downcase, 'sent to', tie: 4)
      (t['operations'] || []).first(10).each do |o|
        real = o.dig('tokenInfo', 'price').is_a?(Hash)
        q.fact('token transfer', "#{money(o['value'].to_f / 10**o.dig('tokenInfo', 'decimals').to_i, Text.clean(o.dig('tokenInfo', 'symbol')))}#{', worthless and probably bait' unless real}", tone: real ? nil : :warn)
        %w[from to].each { |k| q.link(:eth, o[k].to_s.downcase, "token #{k}", tie: 3) }
      end
    end

    # A 64-digit hash might be a file or a Bitcoin transaction. Only the chain knows.
    def bitcoin_tx(q)
      t = begin
        q.get("https://mempool.space/api/tx/#{q.value}", ttl: 86_400)
      rescue Fetch::Missing
        raise
      rescue Fetch::Failed => e
        raise(e.message.include?('said 400') ? Fetch::Missing.new('nothing known') : e)
      end
      q.fact('also', 'a Bitcoin transaction', tone: :warn)
      q.fact('when', Time.at(t.dig('status', 'block_time')).strftime('%Y-%m-%d %H:%M')) if t.dig('status', 'block_time')
      q.fact('moved', money((t['vout'] || []).sum { |o| o['value'].to_i } / 1e8, 'BTC'))
      ins = (t['vin'] || []).filter_map { |i| i.dig('prevout', 'scriptpubkey_address') }.tally
      outs = (t['vout'] || []).filter_map { |o| [o['scriptpubkey_address'], o['value'].to_i] if o['scriptpubkey_address'] }.to_h
      wallets(q, ins, 'sent by', 'BTC', tie: 4, type: :btc) { |n| "#{n} input#{'s' if n > 1}" }
      wallets(q, outs, 'sent to', 'BTC', tie: 4, type: :btc) { |v| money(v / 1e8, 'BTC') }
    end

    def tron(q)
      a = q.get("https://api.trongrid.io/v1/accounts/#{q.value}", ttl: 1800)['data']&.first
      return q.fact('activity', 'never used') unless a

      q.fact('holds', money(a['balance'].to_i / 1e6, 'TRX'))
      q.fact('opened', q.day(Time.at(a['create_time'] / 1000.0))) if a['create_time']
      usdt = (a['trc20'] || []).filter_map { |t| t['TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'] }.first
      q.fact('tokens', money(usdt.to_i / 1e6, 'USDT')) if usdt
      ops = q.get("https://api.trongrid.io/v1/accounts/#{q.value}/transactions/trc20?limit=100", ttl: 1800)['data'] || []
      times = ops.map { |o| o['block_timestamp'] }.compact
      q.fact('last token transfer', q.day(Time.at(times.max / 1000.0))) if times.any?
      big = ops.select { |o| %w[USDT USDC USDD].include?(o.dig('token_info', 'symbol')) }
      token_flows(q, big.map { |o| [o['from'], o['to'], o['value'].to_f / 10**o.dig('token_info', 'decimals').to_i, o.dig('token_info', 'symbol')] })
    end

    def solana(q)
      call = ->(m, *p) { q.fetch.json('https://api.mainnet-beta.solana.com', ttl: 1800, json: { jsonrpc: '2.0', id: 1, method: m, params: p })['result'] }
      q.fact('holds', money(call['getBalance', q.value]&.dig('value').to_i / 1e9, 'SOL'))
      sigs = call['getSignaturesForAddress', q.value, { limit: 200 }] || []
      times = sigs.filter_map { |s| s['blockTime'] }
      q.fact('transactions', sigs.size >= 200 ? '200 or more' : sigs.size.to_s)
      q.fact('last active', q.day(Time.at(times.max))) if times.any?
      q.fact('first active', q.day(Time.at(times.min))) if times.any? && sigs.size < 200
    end

    # ---- the ones where the answer is what it is -------------------------------------------

    def basics(q)
      case q.type
      when :email
        host = q.value.split('@').last
        q.link(:domain, host, 'its mail server', common: MAILBOXES.include?(host), tie: 1)
        q.fact('mailbox', MAILBOXES.include?(host) ? 'a public provider, so the domain says nothing about who' : 'on its own domain')
        q.fact('looks like', 'a role, not a person') if q.value.match?(/\A(?:admin|info|support|abuse|noreply|no-reply|postmaster|contact|sales|billing|security|webmaster)@/)
      when :url
        host = q.value[%r{//(?:[^@/]*@)?([^/:?#]+)}, 1].to_s.downcase
        type = IOC.identify(host)&.first
        q.link(type, host, 'its host', tie: 3) if %i[domain ipv4 onion].include?(type)
        q.fact('port', q.value[%r{//[^/:]+:(\d+)}, 1], tone: :warn)
      when :xmr then q.fact('activity', "can't be seen: Monero hides senders, receivers and amounts", tone: :warn)
      when :doge then q.fact('activity', 'no open explorer to ask for Dogecoin yet')
      when :onion then q.fact('visited', 'no, and scout never will')
      when :domain then base = registrable(q.value)
                        q.link(:domain, base, 'part of', tie: 1) if base != q.value
      when :ipv4, :ipv6 then address(q)
      end
    end

    def address(q)
      ip = IPAddr.new(q.value)
      q.fact('range', 'private, so nobody outside knows anything about it', tone: :warn) unless Sources.public_ip?(ip)
      q.fact('hides behind', 'Cloudflare, so the real server is elsewhere', tone: :warn) if q.lists.cloudflare?(q.value)
    end

    INSIDE = %w[10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 127.0.0.0/8 169.254.0.0/16 100.64.0.0/10 0.0.0.0/8 224.0.0.0/3 192.0.2.0/24 198.51.100.0/24 203.0.113.0/24
                ::1/128 fc00::/7 fe80::/10 ff00::/8 2001:db8::/32].map { |n| IPAddr.new(n) }.freeze

    def public_ip?(ip)
      INSIDE.none? { |n| n.family == ip.family && n.include?(ip) }
    end

    H = IOC::HASHES
    IP = %i[ipv4 ipv6].freeze
    # In the order the answers read best.
    FIRST = [
      Source.new(:ofac, 'OFAC sanctions', %i[btc ltc eth trx xmr sol], :local),
      Source.new(:ransomwhere, 'Ransomwhere', %i[btc], :local),
      Source.new(:crews, 'ransomware.live', %i[onion name], :local),
      Source.new(:claimed, 'leak site claims', %i[domain], :local),
      Source.new(:galaxy, 'MISP and ATT&CK', %i[name attack], :local),
      Source.new(:kev, 'CISA exploited list', %i[cve], :local),
      Source.new(:lolbas, 'LOLBAS', %i[file process], :local),
      Source.new(:vendor, 'IEEE makers', %i[mac eui64], :local),
      Source.new(:tor, 'Tor exits', %i[ipv4], :local),
      Source.new(:spamhaus, 'Spamhaus DROP', %i[ipv4 ipv6 cidr asn], :local),
      Source.new(:feodo, 'Feodo Tracker', %i[ipv4], :local),
      Source.new(:rdap, 'RDAP', %i[domain ipv4 ipv6 cidr asn], 'rdap.org and the registries'),
      Source.new(:dns, 'DNS', NET, :dns),
      Source.new(:ripe, 'RIPEstat', %i[ipv4 ipv6 cidr asn], 'stat.ripe.net'),
      Source.new(:internetdb, 'Shodan InternetDB', %i[ipv4 ipv6], 'internetdb.shodan.io'),
      Source.new(:greynoise, 'GreyNoise', %i[ipv4], 'api.greynoise.io'),
      Source.new(:certs, 'Cert Spotter', %i[domain], 'api.certspotter.com'),
      Source.new(:crtsh, 'crt.sh', %i[domain], 'crt.sh'),
      Source.new(:urlscan, 'urlscan', [:domain, :url, :file, *IP, *H], 'urlscan.io'),
      Source.new(:wayback, 'Wayback Machine', %i[domain url], 'web.archive.org'),
      Source.new(:hashlookup, 'CIRCL hashlookup', %i[md5 sha1 sha256], 'hashlookup.circl.lu'),
      Source.new(:cve, 'CVE record', %i[cve], 'cve.circl.lu'),
      Source.new(:epss, 'EPSS', %i[cve], 'api.first.org'),
      Source.new(:utxo, 'mempool.space', %i[btc ltc], 'mempool.space, litecoinspace.org'),
      Source.new(:bitcoin_tx, 'mempool.space', %i[sha256 crypto_transaction], 'mempool.space'),
      Source.new(:ethereum, 'Ethplorer', %i[eth smart_contract], 'api.ethplorer.io'),
      Source.new(:ethereum_tx, 'Ethplorer', %i[ethtx], 'api.ethplorer.io'),
      Source.new(:tron, 'TronGrid', %i[trx], 'api.trongrid.io'),
      Source.new(:solana, 'Solana', %i[sol], 'api.mainnet-beta.solana.com'),
      Source.new(:virustotal, 'VirusTotal', [:domain, :url, *IP, *H], 'www.virustotal.com', 'virustotal'),
      Source.new(:abusech, 'abuse.ch', [:domain, :url, :ipv4, :md5, :sha1, :sha256], 'abuse.ch (ThreatFox, URLhaus, MalwareBazaar)', 'abusech'),
      Source.new(:otx, 'OTX', [:domain, :url, :cve, *IP, *H.first(3)], 'otx.alienvault.com')
    ].each { |s| s.run = method(s.id) }.freeze
  end
end
