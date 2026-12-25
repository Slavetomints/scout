# frozen_string_literal: true

require 'minitest/autorun'
require 'tmpdir'
require_relative '../lib/scout/hunt'
require_relative '../lib/scout/case'
require_relative '../lib/scout/watch'
require_relative '../lib/scout/pages'
require_relative '../lib/scout/export'
require_relative '../lib/scout/files'
require_relative '../lib/scout/memory'

# Answers from test/fixtures (cut from what the services really sent) and notes who was asked.
class Canned < Scout::Fetch
  ANSWERS = {
    %r{rdap\.org/domain} => 'rdap_domain.json', %r{rdap\.org/ip} => 'rdap_ip.json', /type=A&/ => 'doh_a.json', /type=PTR/ => 'doh_ptr.json',
    /certspotter/ => 'certs.json', /urlscan/ => 'urlscan.json', /web\.archive/ => 'wayback.json', /otx/ => 'otx.json', /internetdb/ => 'internetdb.json',
    /greynoise/ => 'greynoise.json', /hashlookup/ => 'hashlookup.json', /first\.org/ => 'epss.json', /prefix-overview/ => 'ripe_prefix.json', /abuse-contact/ => 'ripe_abuse.json',
    /cve\.circl/ => 'cve.json', %r{mempool\.space/api/address/\w+/txs} => 'btc_txs.json', %r{mempool\.space/api/address} => 'btc.json', %r{v1/prices} => 'prices.json',
    /getAddressInfo/ => 'eth.json', /getAddressHistory/ => 'eth_history.json', /trc20/ => 'tron_trc20.json', /trongrid/ => 'tron.json', /ransomwhe\.re/ => 'ransomwhere.json',
    %r{ransomware\.live/v2/groups} => 'crews.json', /lolbas/ => 'lolbas.json', /oui\.csv/ => 'oui.csv', /torbulk/ => 'tor.txt', /drop_v4/ => 'drop4.jsonl', /asndrop/ => 'asndrop.jsonl',
    /known_exploited/ => 'kev.json', %r{clusters/([\w-]+)\.json} => 'galaxy_%s.json'
  }.freeze
  LISTS = /raw\.githubusercontent|lolrmm|loldrivers|sslbl|ransomwhe\.re|ransomware\.live|lolbas|ieee|torproject|spamhaus|feodo|known_exploited/

  attr_reader :asked, :sent, :also

  def initialize(also = {})
    super('/nonexistent')
    @asked = []
    @sent = []
    @also = also # url pattern => body, or an exception to raise
  end

  def get(url, headers: {}, form: nil, json: nil, **)
    @asked << url
    @sent << [URI(url).host, headers]
    _, own = @also.find { |re, _| url.match?(re) }
    raise own if own.is_a?(Exception)
    return own if own

    re, name = ANSWERS.find { |r, _| url.match?(r) }
    raise Scout::Fetch::Missing, 'nothing known' unless re

    File.binread(File.join(__dir__, 'fixtures', format(name, url[re, 1].to_s)))
  end

  # The services that saw a question, as against the lists that were only downloaded.
  def told = @asked.grep_v(LISTS)
end

class ScoutTest < Minitest::Test
  include Scout

  WANNACRY = '13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94'
  RONIN = '0x098b716b8aaf21512996dc57eb0615e2383e2f96'
  LOCKBIT = 'lockbitapt5x4zkjbcqmz6frdhecqqgadevyiwqxukksspnlidyvd7qd.onion'
  SWITCH = 'iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com'
  SAMPLE = 'ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa'

  def setup = @dir = Dir.mktmpdir
  def teardown = FileUtils.rm_rf(@dir)

  def config(yaml = '')
    File.write("#{@dir}/c.yml", yaml)
    Config.new("#{@dir}/c.yml")
  end

  def hunt(also = {}, yaml = '')
    @fetch = Canned.new(also)
    Hunt.new(config: config(yaml), fetch: @fetch)
  end

  def look(what, also = {}, yaml = '') = hunt(also, yaml).run(*IOC.identify(what))
  def said(report, label) = report.facts.select { |f| f.label == label }.map(&:value)
  def leads(report) = report.leads.map(&:name)
  def link(report, value) = report.links.find { |l| l.value == value }
end
