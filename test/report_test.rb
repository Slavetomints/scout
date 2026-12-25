# frozen_string_literal: true

require 'open3'
require_relative 'helper'

# What gets handed to somebody else: the report, and the list for other tools.
class ReportTest < ScoutTest
  NASTY = '</script><script>alert(1)</script><!--<img src=x onerror=alert(2)>'

  def kase(*what, also: {}, name: 'case')
    k = Case.new(name, dir: @dir)
    what.each { |w| k.add(look(w, also)) }
    k
  end

  def titled = { /urlscan/ => JSON.generate(total: 1, results: [{ task: { time: '2026-12-01' }, page: { domain: SWITCH, title: NASTY, server: "x y" } }]) }

  def test_nothing_anybody_wrote_becomes_part_of_the_page
    k = kase(SWITCH, WANNACRY, also: titled, name: '<script>alert(3)</script>')
    html = Write.report(k, title: NASTY)
    assert_equal 1, html.scan(/<script/).size
    assert_equal 1, html.scan(%r{</script>}).size
    refute_match(/<img|<!--/, html)
    refute_match(%r{\{\{\w+\}\}|/\*[\w.-]+\*/}, html)
    data = JSON.parse(html[/^const DATA = (.*)$/, 1])
    assert_equal 2, data['nodes'].count { |n| n['page'] }
    assert_includes html, "default-src 'none'"
  end

  def test_every_indicator_has_a_page_and_every_link_goes_somewhere
    k = kase(SWITCH, WANNACRY, SAMPLE, '10.0.0.1')
    html = Write.report(k)
    pages = html.scan(/<article id="(\w+)"/).flatten
    assert_equal %w[overview graph timeline i1 i2 i3 i4], pages
    assert_empty html.scan(/href="#(\w+)"/).flatten.uniq - pages
    assert_empty html.scan(/href="([^#"][^"]*)"/).flatten.grep_v(%r{\Ahttps://(?:web\.archive\.org|ransomwhe\.re|otx\.alienvault\.com)/}), 'only to where something was said'
    assert_match(/Both|All|of 4/, html)
    assert_includes html, Explain.fact('registered').split(',').first
  end

  def test_it_is_defanged_all_the_way_through
    html = Write.report(kase("http://#{SWITCH}/x", 'x@evil.com'), graph: false)
    visible = CGI.unescapeHTML(html[/<body.*?<script>/m].gsub(/href="[^"]*"/, '').gsub(/<[^>]+>/, ' '))
    refute_match(/iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea\.com/, visible)
    refute_match(/@evil\.com|http:/, visible)
  end

  def test_leaving_things_out
    k = kase(SWITCH, WANNACRY)
    html = Write.report(k, only: ["btc:#{WANNACRY}"], explain: false, graph: false)
    refute_includes html, 'iuqerfsodp9'
    assert_includes html, 'const DATA = null'
    assert_includes html, '<body class="brief">'
    assert_raises(ArgumentError) { Write.report(k, only: []) }
  end

  # ---- for other tools ----

  SCHEMA = File.expand_path('../schema', __dir__)
  CHECK = <<~PY
    import json, sys
    try:
        import jsonschema
    except ImportError:
        print('missing'); sys.exit()
    check = jsonschema.Draft202012Validator(json.load(open(sys.argv[1])))
    for doc in json.load(sys.stdin):
        e = next(iter(sorted(check.iter_errors(doc), key=lambda e: len(e.path))), None)
        deep = min(e.context, key=lambda c: -len(c.path)) if e and e.context else e
        print('ok' if e is None else '/'.join(map(str, deep.path)) + ': ' + deep.message[:300].replace('\\n', ' '))
  PY

  # Whether each of these passes the schema, asking the validator everybody uses.
  def checked(docs)
    out, err, st = Open3.capture3('python3', '-I', '-c', CHECK, "#{SCHEMA}/ioc.schema.json", stdin_data: JSON.generate(docs))
    assert st.success?, err
    skip 'python has no jsonschema here' if out.strip == 'missing'
    out.lines.map(&:chomp)
  rescue Errno::ENOENT
    skip 'no python here'
  end

  def test_the_examples_say_what_they_should
    good = JSON.parse(File.read("#{SCHEMA}/examples.valid.json"))['iocs']
    bad = JSON.parse(File.read("#{SCHEMA}/examples.invalid.json")).map { |x| x['ioc'] }
    assert_equal ['ok'] * good.size, checked(good)
    assert_empty checked(bad).grep('ok')
  end

  def test_the_export_follows_the_schema
    k = kase(SWITCH, WANNACRY, RONIN, SAMPLE, LOCKBIT, "http://#{SWITCH}/a", 'x@evil.com', 'AS245', 'CVE-2024-3094', 'T1059.001', '1.2.3.0/24', '28:6f:b9:01:02:03', 'scattered spider', 'ASIAQNZGKIQY56JQ7WML', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x', also: titled)
    doc = JSON.parse(Export.json(k))
    assert_equal ['ok'], checked([doc])
    assert_equal k.reports.size, doc['iocs'].size
    dom = doc['iocs'][0]
    assert_equal ['domain', SWITCH], dom.values_at('type', 'value')
    assert_equal ['WannaCry'], dom['malware'].map { |m| m['name'] }
    refute_empty dom['malware'][0]['x_said_by']
    assert_empty doc['iocs'].flat_map(&:keys) & %w[verdict status action confidence], 'those are for a person to say'
    assert_equal doc['iocs'].map { |i| i['id'] }, JSON.parse(Export.json(k))['iocs'].map { |i| i['id'] }
  end

  def test_every_kind_can_be_exported
    good = JSON.parse(File.read("#{SCHEMA}/examples.valid.json"))['iocs']
    k = Case.new('all', dir: @dir)
    good.each do |ex|
      type, value = IOC.identify("#{ex['type']}:#{ex['value']}")
      assert type, "#{ex['type']} isn't taken"
      k.add(Report.new(type, value).tap { |r| r.threads = [] })
    end
    docs = Export.bundle(k)[:iocs]
    wrong = checked(docs).zip(docs).reject { |ok, _| ok == 'ok' }
    assert_empty wrong.map { |why, d| "#{d[:type]}: #{why}" }
  end
end
