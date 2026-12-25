# frozen_string_literal: true

require_relative 'helper'

class SourcesTest < ScoutTest
  def test_a_domain
    r = look(SWITCH)
    assert_equal ['2017-05-12'], said(r, 'registered')
    assert_equal ['Cloudflare, Inc.'], said(r, 'registrar')
    assert_includes said(r, 'page title'), 'Sinkholed by Kryptos Logic'
    assert_equal ['first 2017-05-13, last 2017-05-13'], said(r, 'archived')
    assert_equal 'WannaCry', leads(r).first
    ip = link(r, '104.16.167.228')
    assert ip.common, 'a Cloudflare address says nothing about who'
    assert_includes ip.rel, 'resolves to'
    refute_includes leads(r).join, 'Trojan'
    refute r.busy?
    assert_empty r.failed
  end

  def test_dns
    a = ->(*rows) { JSON.generate({ 'Answer' => rows.map { |t, d| { 'type' => t, 'data' => d } } }) }
    r = look('shop.evil.com', { /type=A&/ => a[[5, 'host.bad.net.'], [1, '203.0.114.7']], /name=evil.com&type=NS/ => a[[2, 'ns1.evil-dns.net.'], [2, 'amy.ns.cloudflare.com.']],
                                /type=MX/ => a[[15, '0 .']], /name=evil.com&type=TXT/ => a[[16, '"google-site-verification=abc"'], [16, '"v=spf1 -all"']],
                                /_dmarc/ => a[[16, '"v=DMARC1; rua=mailto:me@other.net,mailto:x@evil.com"']], /type=SOA/ => a[[6, 'ns1.evil-dns.net. boss.evil-dns.net. 1 2 3 4 5']] })
    assert_equal %w[203.0.114.7 host.bad.net], [link(r, '203.0.114.7'), link(r, 'host.bad.net')].map(&:value)
    ties = r.facts.to_h { |f| [f.value, f.tie] }
    assert_operator ties['ns1.evil-dns.net'], :>, ties['amy.ns.cloudflare.com']
    assert_equal 5, ties['google-site-verification=abc']
    assert_equal ['none, on purpose'], said(r, 'mail')
    assert_equal %w[me@other.net x@evil.com], said(r, 'DMARC reports to')
    assert_equal ['boss.evil-dns.net'], said(r, 'zone contact')
  end

  def test_an_address
    r = look('185.220.101.1')
    assert_match(/Tor exit/, said(r, 'tor').first)
    assert_equal ['53, 80, 443, 2082, 2087, 8080'], said(r, 'open ports')
    assert_equal 'calls itself', link(r, 'one.one.one.one').rel[/calls itself/]
    assert_match(/listed as run for crime/, said(look('1.10.16.5'), 'spamhaus DROP').first)
  end

  def test_a_bitcoin_wallet
    r = look(WANNACRY)
    assert_equal ['WannaCry'], leads(r)
    assert_equal ['145'], said(r, 'transactions')
    assert_match(/\A20\.07 BTC \(\$[\d,]+ today\)\z/, said(r, 'received').first)
    assert(r.links.any? { |l| l.rel == 'paid by' })
  end

  def test_spending_together_is_a_lead_unless_it_is_a_coinjoin
    me = 'me'
    tx = ->(ins, outs) { { 'vin' => ins.map { |a, v| { 'prevout' => { 'scriptpubkey_address' => a, 'value' => v } } }, 'vout' => outs.map { |a, v| { 'scriptpubkey_address' => a, 'value' => v } } } }
    f = Sources.utxo_flows([
      tx[{ me => 5, 'mine too' => 3 }, { 'shop' => 6, me => 2 }],
      tx[{ me => 5, 'a' => 5, 'b' => 5 }, { 'x' => 4, 'y' => 4, 'z' => 4 }],
      tx[{ 'payer' => 9, 'small' => 1 }, { me => 8, 'change' => 2 }]
    ], me)
    assert_equal({ 'mine too' => 1 }, f[:with])
    assert_equal({ 'shop' => 6 }, f[:to])
    assert_equal({ 'payer' => 8 }, f[:from])
    assert_equal 1, f[:joins]
  end

  def test_a_sanctioned_wallet_and_who_it_paid
    other = "0x#{'35fb6f6db4fb05e6a4ce86f2c93691425626d4b1'}"
    r = look(RONIN, { /addresses_ETH/ => "#{RONIN}\n#{other}\n",
                      /getAddressTransactions/ => JSON.generate([{ timestamp: 1_650_000_000, from: RONIN, to: other, value: 33_568.15, success: true },
                                                                 { timestamp: 1_650_000_001, from: RONIN, to: "0x#{'1' * 40}", value: 9, success: false }]) })
    assert_equal 'OFAC sanctions', leads(r).first
    paid = link(r, other)
    assert paid.hot
    assert_equal '33,568.15 ETH, sanctioned (OFAC)', paid.note
    assert_nil link(r, "0x#{'1' * 40}"), 'a transaction that failed moved nothing'
    assert_equal ['paid 1 address: sanctioned (OFAC)'], said(r, 'money trail')
  end

  def test_tron
    r = look('TNXoiAJ3dct8Fjg4M9fkLFh9S2v9TXc32G')
    assert(said(r, 'holds').first.end_with?('TRX'))
    assert(r.links.any? { |l| l.rel == 'got USDT from' })
  end

  def test_an_onion_site_is_named_and_never_visited
    r = look(LOCKBIT)
    assert_equal ['lockbit3'], leads(r)
    assert_equal ['no, and scout never will'], said(r, 'visited')
    assert_empty @fetch.told
    assert_equal 3, r.links.count { |l| l.type == :onion }
  end

  def test_a_crew_by_any_of_its_names
    ['Scattered Spider', 'scattered-spider', 'UNC3944', 'G1015', 'octo tempest'].each do |n|
      r = look(n)
      assert_equal ['Scattered Spider'], said(r, 'known as'), n
      assert(r.links.any? { |l| l.type == :attack && l.rel == 'uses' }, n)
    end
    assert_empty @fetch.told, 'a name is looked up here'
    assert link(look('scatered spider'), 'Scattered Spider'), 'a typo gets a suggestion'
  end

  def test_a_technique_says_who_uses_it
    t = JSON.parse(File.read("#{__dir__}/fixtures/galaxy_mitre-attack-pattern.json"))['values'].map { |v| v.dig('meta', 'external_id') }.find { |i| i != 'T1059.001' }
    assert(link(look(t), 'Scattered Spider'))
  end

  def test_files_hashes_and_the_rest
    r = look(SAMPLE)
    assert_match(/as malware/, said(r, 'known file').first)
    assert link(r, '84c82835a5d21bbcf75a61706d8ab549')
    assert_match(/dll/, said(look('rundll32.exe'), 'ships with Windows').first)
    assert_match(/Nokia/, said(look('28:6f:b9:01:02:03'), 'made by').first)
    assert_match(/made up by software/, said(look('02:00:00:01:02:03'), 'kind').first)
    assert_match(/run for crime/, said(look('AS245'), 'spamhaus DROP').first)
  end

  def test_a_cve
    r = look('CVE-2024-3094')
    assert_equal ['10 critical'], said(r, 'severity')
    assert_match(/90\.9% in the next 30 days/, said(r, 'odds of attack').first)
    assert_match(/yes, known since 2021-11-03/, said(look('CVE-2020-29583'), 'exploited').first)
  end

  def test_a_url_brings_its_host_along_and_a_mailbox_provider_does_not
    r = look("https://#{SWITCH}/x")
    assert_equal [SWITCH], r.facts.map(&:about).compact.uniq
    assert link(r, SWITCH)
    look('someone@gmail.com')
    assert_empty @fetch.told
  end

  def test_a_private_address_is_nobody_elses_business
    ['10.1.2.3', '192.168.0.9', '127.0.0.1', '100.64.1.1', 'fe80::1', 'fd00::2'].each do |ip|
      r = look(ip)
      assert_empty @fetch.told, ip
      assert_match(/private/, said(r, 'range').first)
    end
  end

  def test_careful_modes_ask_no_more_than_they_say
    look(SWITCH, {}, "mode: local\n")
    assert_empty @fetch.told
    look("https://#{SWITCH}/x", {}, "mode: quiet\n")
    refute_empty @fetch.told
    assert_empty @fetch.asked.grep(/dns\.google/)
    look(SWITCH, {}, "skip: [urlscan, otx]\n")
    assert_empty @fetch.asked.grep(/urlscan|otx/)
    # A config that can't be read might have said "local".
    look(SWITCH, {}, "mode: [local\n")
    assert_empty @fetch.told
  end

  # The one promise that matters: whatever it's given, it only ever talks to who it says.
  def test_the_indicator_itself_is_never_contacted
    allowed = %w[rdap.org dns.google stat.ripe.net internetdb.shodan.io api.greynoise.io api.certspotter.com crt.sh urlscan.io web.archive.org hashlookup.circl.lu
                 cve.circl.lu api.first.org mempool.space litecoinspace.org api.ethplorer.io api.trongrid.io api.mainnet-beta.solana.com otx.alienvault.com
                 raw.githubusercontent.com api.ransomwhe.re api.ransomware.live lolbas-project.github.io standards-oui.ieee.org check.torproject.org www.spamhaus.org
                 feodotracker.abuse.ch www.cisa.gov lolrmm.io www.loldrivers.io sslbl.abuse.ch login.microsoftonline.com]
    [SWITCH, "http://#{SWITCH}/a", '185.220.101.1', "http://#{LOCKBIT}/", LOCKBIT, WANNACRY, RONIN, 'x@evil.com', SAMPLE, '1.2.3.0/24', 'AS245'].each do |i|
      look(i)
      assert_empty @fetch.asked.map { |u| URI(u).host }.uniq - allowed, i
    end
  end

  def test_one_source_down_costs_only_its_own_answers
    r = look(SWITCH, { /rdap/ => Fetch::Failed.new("rdap.org can't be reached"), /certspotter/ => '{"odd":"shape"}', /urlscan/ => '[1,2]' })
    assert_equal "rdap.org can't be reached", r.failed['RDAP']
    assert_match(/didn't make sense/, r.failed['urlscan'])
    assert_equal 'WannaCry', leads(r).first
  end

  def test_keys_go_only_where_they_belong
    keys = "keys: { otx: OTXKEY, abusech: ABUSEKEY, virustotal: VTKEY }\n"
    look(SAMPLE, { /virustotal/ => '{"data":{"attributes":{"last_analysis_stats":{"malicious":60,"harmless":5},"popular_threat_classification":{"suggested_threat_label":"trojan.wannacry"}}}}',
                   /threatfox/ => '{"query_status":"ok","data":[{"malware_printable":"WannaCryptor","confidence_level":100,"threat_type":"payload","first_seen":"2020-01-01"}]}',
                   /mb-api/ => '{"query_status":"hash_not_found"}' }, keys)
    where = { 'OTXKEY' => 'otx.alienvault.com', 'ABUSEKEY' => /abuse\.ch\z/, 'VTKEY' => 'www.virustotal.com' }
    used = @fetch.sent.flat_map { |host, h| h.values.filter_map { |v| [v, host] if where[v] } }
    assert_equal where.keys.sort, used.map(&:first).uniq.sort
    used.each { |k, host| assert_operator where[k], :===, host }
    look(SAMPLE)
    assert_empty @fetch.asked.grep(/virustotal|abuse\.ch/), 'without a key they are left alone'
  end

  def test_what_criminals_wrote_cannot_drive_the_terminal
    nasty = "evil\e[2J\e]0;title\a‮gnp.exe"
    r = look(SWITCH, { /urlscan/ => JSON.generate(total: 1, results: [{ task: { time: '2026-12-01' }, page: { domain: SWITCH, title: nasty, server: nasty } }]) })
    all = [*r.facts, *r.links, *r.leads].flat_map { |x| x.to_a.grep(String) }.join
    refute_match(/[\u0000-\u001f\u007f‮]/, all)
    assert_includes said(r, 'page title').first, 'evil'
  end

  def test_report_titles_count_and_ordinary_words_do_not
    titles = ['WannaCry Ransomware Threat Intelligence', 'WannaCry', 'Rogue RDP and the Photo Gallery', 'Unknown stuff']
    pulses = titles.map { |t| { name: t, indicator_count: 3, adversary: 'Unknown Threat Actor', author: { username: 'x' } } }
    r = look('evil.com', { /otx/ => JSON.generate(pulse_info: { count: 4, pulses: pulses }) })
    assert_equal ['WannaCry'], leads(r)
    assert_match(/\A2 of 4/, r.leads[0].why)
  end

  def test_registrable
    { 'a.b.evil.com' => 'evil.com', 'login.evil.co.uk' => 'evil.co.uk', 'evil.co' => 'evil.co', 'x.evil.pl' => 'evil.pl', 'a.evil.com.br' => 'evil.com.br' }.each do |d, want|
      assert_equal want, Sources.registrable(d)
    end
  end
end
