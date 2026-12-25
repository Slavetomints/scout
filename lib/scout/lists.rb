# frozen_string_literal: true

require 'ipaddr'
require 'json'
require 'set'
require_relative 'fetch'
require_relative 'text'

module Scout
  # The lists scout downloads whole and reads on this machine. Checking one of these tells
  # nobody what you're looking at.
  class Lists
    DAY = 86_400
    OFAC = 'https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_%s.txt'
    GALAXY = 'https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/%s.json'
    COINS = { btc: %w[XBT], ltc: %w[LTC], eth: %w[ETH USDT USDC ARB BSC ETC], trx: %w[TRX USDT], xmr: %w[XMR], sol: %w[SOL] }.freeze
    CLUSTERS = [%w[threat-actor crew], %w[mitre-intrusion-set crew], %w[malpedia malware], %w[mitre-malware malware], %w[ransomware ransomware],
                %w[mitre-attack-pattern technique]].freeze
    # What Cloudflare publishes as its own (cloudflare.com/ips). A shared address there means nothing.
    CLOUDFLARE = %w[173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20
                    188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
                    2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32].map { |n| IPAddr.new(n) }.freeze

    # A crew, family or technique, from MISP's galaxy and MITRE ATT&CK.
    Entry = Struct.new(:name, :kind, :id, :also, :text, :refs, :country, :uuid, :uses, keyword_init: true)

    def initialize(fetch)
      @fetch = fetch
      @kept = {}
      @lock = Mutex.new
    end

    # Sanctioned by the US Treasury.
    def sanctioned?(coin, address)
      (COINS[coin] || []).any? do |code|
        once("ofac#{code}") { lines(format(OFAC, code)).to_set(&:downcase) }.include?(address.downcase)
      rescue Fetch::Missing
        false
      end
    end

    # Bitcoin addresses tied to ransomware payments, with the family: { address => row }.
    def ransomwhere
      once(:ransomwhere) { json('https://api.ransomwhe.re/export').fetch('result').to_h { |r| [r['address'], r.except('transactions')] } }
    end

    # What a wallet is known for, in words, or nil. Checked for every counterparty too.
    def known_wallet(coin, address)
      return 'sanctioned (OFAC)' if sanctioned?(coin, address)
      return unless coin == :btc && (r = ransomwhere[address])

      r['family'] == 'Unlabeled' ? 'ransomware payments (Ransomwhere)' : "#{Text.clean(r['family'])} ransomware (Ransomwhere)"
    end

    def tor_exit?(ip) = once(:tor) { lines('https://check.torproject.org/torbulkexitlist', 3 * 3600).to_set }.include?(ip)

    # The Spamhaus DROP entry covering an address or a network, if any.
    def dropped(ip)
      net = IPAddr.new(ip)
      nets = once(net.ipv4? ? :drop4 : :drop6) do
        jsonl("https://www.spamhaus.org/drop/drop_#{net.ipv4? ? 'v4' : 'v6'}.json").filter_map { |r| [IPAddr.new(r['cidr']), r] if r['cidr'] }
      end
      nets.find { |n, _| n.include?(net) }&.last
    end

    def dropped_asn(num) = once(:asndrop) { jsonl('https://www.spamhaus.org/drop/asndrop.json').filter_map { |r| [r['asn'], r] if r['asn'] }.to_h }[num]
    def feodo(ip) = once(:feodo) { json('https://feodotracker.abuse.ch/downloads/ipblocklist.json').to_h { |r| [r['ip_address'], r] } }[ip]
    def kev(cve) = once(:kev) { json('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json').fetch('vulnerabilities').to_h { |r| [r['cveID'], r] } }[cve]
    def lolbas(file) = once(:lolbas) { json('https://lolbas-project.github.io/api/lolbas.json', 7 * DAY).to_h { |r| [r['Name'].to_s.downcase, r] } }[file.downcase]

    # Who made a network card, from its first three bytes.
    def vendor(mac)
      csv = once(:oui) { @fetch.get('https://standards-oui.ieee.org/oui/oui.csv', ttl: 30 * DAY, keep: true) }
      m = csv.dup.force_encoding(Encoding::BINARY).match(/^MA-L,#{mac.delete(':')[0, 6].upcase},(?:"((?:[^"]|"")*)"|([^,\r\n]*))/n)
      Text.clean((m[1] || m[2]).gsub('""', '"')) if m
    end

    # Ransomware crews and their sites, from ransomware.live.
    def crews = once(:crews) { json('https://api.ransomware.live/v2/groups') }

    def crew_of_onion(host)
      base = host.split('.').last(2).join('.')
      crews.find { |c| (c['locations'] || []).any? { |l| l['fqdn'].to_s.downcase.end_with?(base) } }
    end

    def crew(name) = crews.find { |c| [c['name'], c['altname']].compact.any? { |n| plain(n) == plain(name) } }
    def claims = once(:claims) { json('https://api.ransomware.live/v2/recentvictims', 1800) }

    # Ransomware by the marks it leaves: { name, extensions, notes }.
    def lockers
      once(:lockers) do
        json(format(GALAXY, 'ransomware'), 7 * DAY).fetch('values').filter_map do |v|
          meta = v['meta'] || {}
          ext = Array(meta['extensions']).map { |e| e.to_s.downcase.strip }.map { |e| e.start_with?('.') ? e : ".#{e}" }
          notes = Array(meta['ransomnotes-filenames']).map { |n| n.to_s.downcase.strip }
          { name: Text.clean(v['value']), extensions: ext, notes: notes } if ext.any? || notes.any?
        end
      end
    end

    # The remote management tool a name, a file or a domain belongs to.
    def rmm(type, value)
      all = once(:rmm) { json('https://lolrmm.io/api/rmm_tools.json', 7 * DAY) }
      want = value.downcase
      case type
      when :domain then all.find { |t| self.class.rmm_domains(t).any? { |d| want == d || want.end_with?(".#{d}") } }
      when :file, :process
        return unless want.end_with?('.exe', '.msi', '.dmg')

        all.find { |t| self.class.rmm_files(t).any? { |f| f.downcase == want } || (t.dig('Details', 'InstallationPaths') || []).any? { |p| p.to_s.downcase.end_with?("\\#{want}") } }
      else all.find { |t| plain(t['Name']) == plain(value) } || (plain(value).length > 4 && all.find { |t| plain(t['Name']).start_with?(plain(value)) })
      end || nil
    end

    # The names it goes by on disk. Some entries hold one, some a list of them.
    def self.rmm_files(tool)
      pe = tool.dig('Details', 'PEMetadata')
      (pe.is_a?(Hash) ? [pe] : Array(pe)).flat_map { |p| [p['Filename'], p['OriginalFileName']] }.grep(/\S/).uniq
    end

    # Its own hosts, without the clouds and stores it only borrows.
    def self.rmm_domains(tool)
      (tool.dig('Artifacts', 'Network') || []).flat_map { |n| Array(n['Domains']) }.map { |d| d.to_s.downcase.delete_prefix('*.').strip }
                                              .select { |d| d.count('.').positive? && !d.match?(/[*\s\/]|\A\d|user_managed/) && !d.match?(/(?:\A|\.)(?:amazonaws\.com|cloudfront\.net|azure\w*\.\w+|windows\.net|google\.com|googleapis\.com|microsoft\.com|github\.com)\z/) }.uniq
    end

    # A driver attackers are known to bring along, by file name or hash.
    def bad_driver(value)
      index = once(:drivers) do
        json('https://www.loldrivers.io/api/drivers.json', 7 * DAY).each_with_object({}) do |d, h|
          known = d['KnownVulnerableSamples'] || []
          row = { category: d['Category'].to_s, technique: d['MitreID'].to_s[/\AT\d{4}(?:\.\d{3})?/], hashes: known.map { |s| s['SHA256'].to_s.downcase }.reject(&:empty?) }
          [*Array(d['Tags']), *known.flat_map { |s| [s['Filename'], s['MD5'], s['SHA1'], s['SHA256']] }].each { |k| h[k.to_s.downcase] ||= row unless k.to_s.empty? }
        end
      end
      index[value.downcase]
    end

    # { fingerprint => why }, from abuse.ch's certificate or JA3 blacklist.
    def sslbl(which)
      once(:"sslbl_#{which}") do
        body = @fetch.get("https://sslbl.abuse.ch/blacklist/#{which == :ja3 ? 'ja3_fingerprints' : 'sslblacklist'}.csv", ttl: DAY, keep: true)
        body.each_line.reject { |l| l.start_with?('#') }.to_h { |l| (c = l.strip.split(',')) && (which == :ja3 ? [c[0], c[3]] : [c[1], c[2]]) }
      end
    end

    # ---- countries, phones, USB ----

    def countries = once(:countries) { json('https://raw.githubusercontent.com/mledoze/countries/master/countries.json', 90 * DAY) }
    def country(code) = countries.find { |c| c['cca2'] == code.to_s.upcase }&.dig('name', 'common')

    # Whose number that is, by the longest calling code that starts it: [country, code].
    def country_of_number(digits)
      codes = once(:calling) do
        countries.each_with_object({}) do |c, h|
          root = c.dig('idd', 'root').to_s.delete('+')
          tails = c.dig('idd', 'suffixes') || []
          # Countries sharing one code (the US and its neighbors) are told apart by area code.
          (tails.size > 1 && root == '1' ? tails.map { |t| root + t } + ([root] * (c['cca2'] == 'US' ? 1 : 0)) : tails.map { |t| root + t }).each { |k| h[k] ||= c.dig('name', 'common') unless k.empty? }
        end.merge('1' => 'United States or Canada', '7' => 'Russia or Kazakhstan', '44' => 'United Kingdom')
      end
      codes.keys.select { |k| digits.start_with?(k) }.max_by(&:length)&.then { |k| [codes[k], k] }
    end

    def mobile_network(imsi)
      all = once(:mcc) { json('https://raw.githubusercontent.com/pbakondy/mcc-mnc-list/master/mcc-mnc-list.json', 90 * DAY) }
      [6, 5].each { |n| (r = all.find { |x| "#{x['mcc']}#{x['mnc']}" == imsi[0, n] }) and return r }
      r = all.find { |x| x['mcc'] == imsi[0, 3] } and r.slice('countryName')
    end

    # [maker, product]
    def usb(vid, pid)
      text = once(:usb) { @fetch.get('https://raw.githubusercontent.com/usbids/usbids/master/usb.ids', ttl: 90 * DAY, keep: true).dup.force_encoding(Encoding::UTF_8).scrub }
      block = text[/^#{vid.downcase}  .*\n(?:[\t#].*\n)*/] or return
      [Text.clean(block.lines.first[6..]), Text.clean(block[/^\t#{pid.downcase}  (.*)$/, 1].to_s)]
    end

    # Every name the galaxy knows, under a plain spelling of it: { 'apt29' => [entries] }.
    def names
      once(:names) do
        index = Hash.new { |h, k| h[k] = [] }
        entries.each { |e| [e.name, e.id, *e.also].compact.map { |n| plain(n) }.uniq.each { |k| index[k] << e if k.length > 2 } }
        index.default = nil
        index
      end
    end

    def entries
      once(:entries) do
        CLUSTERS.flat_map do |file, kind|
          json(format(GALAXY, file), 7 * DAY).fetch('values').map do |v|
            meta = v['meta'] || {}
            id = meta['external_id']
            Entry.new(name: Text.clean(v['value'].to_s.sub(/ - #{Regexp.escape(id.to_s)}\z/, '')), kind: kind.to_sym, id: id.is_a?(String) ? id : nil,
                      also: Array(meta['synonyms']).map { |s| Text.clean(s) }, text: v['description'].to_s, refs: Array(meta['refs']),
                      country: meta['country'], uuid: v['uuid'],
                      uses: (v['related'] || []).filter_map { |r| r['dest-uuid'] if r['type'] == 'uses' })
          end
        end
      end
    end

    def by_uuid = once(:by_uuid) { entries.to_h { |e| [e.uuid, e] } }

    # The same name however it's spelled: "APT 29", "apt-29" and "APT29".
    def plain(name) = name.to_s.downcase.gsub(/[^\p{L}\p{N}]/, '')

    def cloudflare?(ip)
      a = IPAddr.new(ip)
      CLOUDFLARE.any? { |n| n.family == a.family && n.include?(a) }
    rescue IPAddr::Error
      false
    end

    private

    # Each list is read once a run, whichever thread gets there first. A list can be built
    # from another, so the lock is per list.
    def once(key)
      slot = @lock.synchronize { @kept[key] ||= { lock: Mutex.new } }
      slot[:lock].synchronize do
        slot[:value] = yield unless slot.key?(:value)
        slot[:value]
      end
    end

    def json(url, ttl = DAY) = @fetch.json(url, ttl: ttl, keep: true)
    def lines(url, ttl = DAY) = @fetch.get(url, ttl: ttl, keep: true).split(/\s+/).reject(&:empty?)
    def jsonl(url) = @fetch.get(url, ttl: DAY, keep: true).each_line.filter_map { |l| JSON.parse(l) unless l.strip.empty? }
  end
end
