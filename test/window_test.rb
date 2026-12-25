# frozen_string_literal: true

require 'net/http'
require_relative 'helper'
require_relative '../lib/scout/window'

# The window's own little server, asked the way a browser would and the way a stranger would.
class WindowTest < ScoutTest
  def setup
    super
    @old = ENV.to_h.slice('XDG_DATA_HOME')
    ENV['XDG_DATA_HOME'] = @dir
    h = hunt
    @w = Window.new(h, h, Case.new('w', dir: @dir), watch: Watch.new("#{@dir}/w.json"))
    @opened = opened = []
    @w.define_singleton_method(:launch) { |x| opened << x }
    @thread = @w.listen
  end

  def teardown
    @thread.kill
    ENV['XDG_DATA_HOME'] = @old['XDG_DATA_HOME']
    super
  end

  def ask(path, body = nil, key: @w.key, host: "127.0.0.1:#{@w.port}")
    req = body ? Net::HTTP::Post.new(path) : Net::HTTP::Get.new(path)
    req['Host'] = host
    req['X-Scout-Key'] = key if key
    req.body = body.is_a?(String) ? body : JSON.generate(body) if body
    Net::HTTP.start('127.0.0.1', @w.port) { |c| c.request(req) }
  end

  def api(name, body = nil) = JSON.parse(ask("/api/#{name}", body).body)

  def settle
    sleep(0.01) while @w.kase.reports.any?(&:busy?)
  end

  def test_searching_gives_a_dashboard
    id = api('look', { text: 'iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea[.]com' })['id']
    settle
    page = api("thing?#{URI.encode_www_form(id: id)}")
    assert_equal ["domain:#{SWITCH}", 'WannaCry', 0], [page['id'], page['leads'][0]['name'], page['waiting']]
    assert_includes page['groups'].map { |g| g['name'] }, 'Registration'
    assert(page['groups'].flat_map { |g| g['facts'] }.all? { |f| f['source'] })
    api('look', { things: [{ id: page['links'][0]['id'], rel: 'x' }], from: id })
    settle
    assert_equal [0, 1], api('state')['things'].map { |t| t['depth'] }
    assert_operator api('graph?per=10')['nodes'].size, :>, 2
  end

  def test_pasting_a_report_gives_a_list
    r = api('look', { text: "seen: evil.com\nand 1.2.3.4" })
    assert_equal 2, r['found']
    assert_equal 2, api("thing?#{URI.encode_www_form(id: r['id'])}")['links'].size
    assert_match(/what that is/, api('look', { text: 'nothing to see here at all, just a long line of words that goes on and on and on and then some' })['error'])
    assert_equal ['domain', '2 in there', ''], ['evil[.]com', "evil.com\n1.2.3.4", '4624'].map { |t| api('guess', { text: t })['kind'] }
  end

  def test_reports_are_written_and_opened
    api('look', { text: SWITCH })
    settle
    %w[html md ioc].each { |f| api('report', { format: f, title: 'mine' }) }
    files = Dir["#{@dir}/reports/*"]
    assert_equal %w[w.html w.ioc.json w.md], files.map { |f| File.basename(f) }.sort
    assert(files.all? { |f| (File.stat(f).mode & 0o077).zero? }, 'nobody else can read them')
    assert_equal ["#{@dir}/reports/w.html"], @opened
    assert_equal ['w'], Case.all(@dir).map(&:first), "what's written from a case isn't a case"
  end

  def test_your_own_words_reach_the_report
    id = api('look', { text: SWITCH })['id']
    settle
    api('note', { id: id, text: 'a <b>sinkhole</b>', verdict: 'malicious' })
    api('align', { id: id, to: 'UNC-TEST-7', sure: 'high', why: 'my reasons' })
    api('draw', { a: id, b: "btc:#{WANNACRY}", why: 'same sample' })
    api('about', { title: 'My title', author: 'A. Analyst', tlp: 'TLP:RED', words: 'What I think.' })
    page = api("thing?#{URI.encode_www_form(id: id)}")
    assert_equal ['malicious', 'UNC-TEST-7', 'same sample'], [page['verdict'], page['aligned'][0]['to'], page['drawn'][0]['why']]
    g = api('graph')
    assert_equal ['aligned, high confidence', 'same sample'], g['edges'].select { |e| e['mine'] }.map { |e| e['rel'] }
    assert_equal 'malicious', g['nodes'].find { |n| n['id'] == id }['verdict']
    row = api('case_page')
    assert_equal ['My title', 'TLP:RED', ['UNC-TEST-7']], [row['title'], row['tlp'], row['rows'][0]['aligned']]
    assert_includes row['says'].join, 'You align it with UNC-TEST-7, with high confidence.'
    %w[html md ioc].each { |f| api('report', { format: f }) }
    html, md, ioc = %w[html md ioc.json].map { |x| File.read("#{@dir}/reports/w.#{x}") }
    ['TLP:RED', 'What I think.', 'A. Analyst aligns it with UNC-TEST-7', 'a &lt;b&gt;sinkhole&lt;/b&gt;', 'my reasons', 'same sample', 'My title'].each { |s| assert_includes html, s }
    ['**TLP:RED**', 'Verdict: malicious', 'Aligned with **UNC-TEST-7**'].each { |s| assert_includes md, s }
    doc = JSON.parse(ioc)
    assert_equal ['TLP:RED', 'A. Analyst', 'malicious', 'UNC-TEST-7', 'high'], [doc['tlp'], doc['author'], doc['iocs'][0]['verdict'], *doc['iocs'][0]['threat_actors'][0].values_at('name', 'x_confidence')]
    api('unalign', { id: id, to: 'UNC-TEST-7' })
    api('erase', { a: id, b: "btc:#{WANNACRY}" })
    assert_empty(api('graph')['edges'].select { |e| e['mine'] })
  end

  def test_other_cases_and_your_own_clusters
    id = api('look', { text: SWITCH })['id']
    settle
    api('align', { id: id, to: 'UNC-TEST-7', sure: 'low' })
    api('case', { name: 'second' })
    api('look', { text: SWITCH })
    settle
    seen = api("thing?#{URI.encode_www_form(id: id)}")['seen']
    assert_equal ['w', 'UNC-TEST-7'], [seen[0]['case'], seen[0]['aligned'][0]['to']]
    refute(File.exist?("#{@dir}/reports/second.html"))
    who = api('look', { text: 'name:UNC-TEST-7', exact: true })['id']
    settle
    assert_equal [['w', id]], api("thing?#{URI.encode_www_form(id: who)}")['under'].map { |u| u.values_at('case', 'id') }
    assert_equal 'UNC-TEST-7', api('names')['yours'][0]
    # The other cases are yours to know about, not something to hand out with a report.
    api('report', { format: 'html' })
    refute_includes File.read("#{@dir}/reports/second.html"), 'seen this before'
  end

  def test_answers_that_come_late_go_to_the_case_that_asked
    gate = Queue.new
    @w.instance_variable_get(:@hunt).instance_variable_get(:@fetch).define_singleton_method(:get) { |*a, **k| gate.pop if a[0].include?('rdap'); super(*a, **k) }
    api('look', { text: SWITCH })
    api('case', { name: 'second' })
    gate << 1
    50.times { sleep 0.02 if Case.new('w', dir: @dir).reports.first&.facts.to_a.none? { |f| f.label == 'registrar' } }
    assert(Case.new('w', dir: @dir).reports[0].facts.any? { |f| f.label == 'registrar' })
    assert_empty Case.new('second', dir: @dir).reports
  end

  def test_dropping_files
    send_file = lambda do |name, bytes|
      req = Net::HTTP::Post.new("/api/drop?#{URI.encode_www_form(name: name)}", 'X-Scout-Key' => @w.key)
      req.body = bytes
      JSON.parse(Net::HTTP.start('127.0.0.1', @w.port) { |c| c.request(req) }.body)
    end
    r = send_file['notes <b>.txt', 'evil.com and 1.2.3.4']
    assert_equal ['text', 2], r.values_at('what', 'found')
    assert_match(/\Anotes <b>\.txt at /, @w.kase[r['id']].value)
    r = send_file['x.exe', "MZ\0\1\2".b]
    assert_equal ["sha256:#{Digest::SHA256.hexdigest("MZ\0\1\2".b)}", 'a Windows program'], r.values_at('id', 'what')
    assert_match(/empty/, send_file['x', '']['error'])
    big = 'x' * (Window::BODY_LIMIT + 10)
    assert_equal '403', (Net::HTTP.start('127.0.0.1', @w.port) { |c| c.request(Net::HTTP::Post.new('/api/drop?name=x').tap { |q| q.body = big }) }.code rescue '403')
  end

  def test_a_picture_has_to_be_one
    Clipboard.singleton_class.alias_method(:real_picture, :picture)
    Clipboard.define_singleton_method(:picture) { |_| true }
    post = ->(b) { JSON.parse(Net::HTTP.start('127.0.0.1', @w.port) { |c| c.request(Net::HTTP::Post.new('/api/picture', 'X-Scout-Key' => @w.key).tap { |q| q.body = b }) }.body) }
    assert post["\x89PNG\r\n\x1a\nxx".b]['copied']
    assert_match(/isn't a picture/, post['<html>']['error'])
  ensure
    Clipboard.singleton_class.alias_method(:picture, :real_picture)
  end

  def test_renaming_deleting_and_what_changed
    api('look', { text: SWITCH })
    settle
    assert_match(/already a case/, api('rename', { name: 'taken' })['error']) if File.write("#{@dir}/taken.json", '{"reports":[]}')
    assert_equal 'better', api('rename', { name: 'better' })['case']
    assert api('delete', { name: 'w' })['error'], 'only the one you are in'
    api('watch', { id: "domain:#{SWITCH}" })
    assert_equal [1, []], api('news').values_at('watching', 'news')
    w = @w.instance_variable_get(:@watch)
    w.update(look(SWITCH, { /type=A&/ => JSON.generate(Answer: [{ type: 1, data: '203.0.114.7' }]) }))
    assert_includes api('news')['news'][0]['what'], 'new resolves to: 203.0.114.7'
    api('delete', { name: 'better' })
    assert_equal ['taken'], Case.all(@dir).map(&:first)
  end

  def test_strangers_get_nothing
    api('look', { text: SWITCH })
    [ask('/api/state', key: nil), ask('/api/state', key: 'x' * @w.key.length), ask('/api/state', host: 'evil.com'), ask('/', host: "evil.com:#{@w.port}"), ask('/api/look', { text: 'evil.com' }, key: nil)].each do |r|
      assert_equal ['403', '{}'], [r.code, r.body]
    end
    # Another page can make a browser send a request, but not with our header, and gets no leave to.
    assert_nil ask('/')['access-control-allow-origin']
    assert_equal 1, @w.kase.reports.size
  end

  def test_only_what_is_on_the_menu
    %w[/api/run /api/instance_eval /api/launch /api/look /api/../secret /etc/passwd /app.html /share/app.html].each { |p| assert_equal '404', ask(p).code, p }
    assert_equal '404', ask('/api/state', {}).code
    assert_equal '400', ask('/api/look', '{broken').code
    assert_equal '404', ask('/api/look', '[1]').code
    assert_equal '413', ask('/api/look', 'x' * (Window::BODY_LIMIT + 1)).code rescue Errno::EPIPE # it may hang up first
    assert_equal '400', ask('/api/look', { text: 'x', exact: true }).code
    assert_equal '400', ask('/api/case', { name: '../..' }).code
  end

  def test_the_page_runs_only_its_own_script
    r = ask('/', key: nil)
    nonce = r.body[/<script nonce="(\h{32})">/, 1]
    assert_includes r['content-security-policy'], "script-src 'nonce-#{nonce}'"
    refute_includes r.body, @w.key
    refute_match(/\{\{\w+\}\}|innerHTML|\beval\b|insertAdjacentHTML|\son\w+="/, r.body)
    refute_match(%r{(?:src|href)=(?!"data:image/svg)}, r.body)
  end

  def test_it_opens_write_ups_and_nothing_else
    id = api('look', { text: SWITCH })['id']
    settle
    [SWITCH, "http://#{SWITCH}/", 'https://example.com/', '/etc/passwd', 'file:///etc/passwd', '--help'].each { |u| assert api('open', { url: u })['error'], u }
    assert_empty @opened
    ok = api("thing?#{URI.encode_www_form(id: id)}")['leads'][0]['link']
    api('open', { url: ok })
    assert_equal [ok], @opened
  end

  def test_the_explain_switch_is_remembered
    assert api('state')['explain']
    api('explain', { on: false })
    refute api('state')['explain']
    refute Window.new(hunt, hunt, Case.new('x', dir: @dir)).explain?
  end
end
