# frozen_string_literal: true

require_relative 'helper'

class CaseTest < ScoutTest
  def report(type, value, facts: [], links: [], leads: [], from: nil)
    r = Report.new(type, value, from: from)
    r.threads = []
    r.add(facts.map { |l, v, t| Fact.new(label: l, value: v, source: 'x', tie: t) }, leads.map { |n, k, s| Lead.new(name: n, kind: k, why: 'w', source: 'x', score: s) },
          links.map { |t, v, rel, tie, common| Link.new(type: t, value: v, rel: rel, source: 'x', tie: tie, common: common) })
    r
  end

  def test_ties_weigh_what_is_shared
    ties = Ties.find([
      report(:domain, 'a.com', facts: [['registrar', 'Big One', 0.5], ['ownership token', 'verify=1', 5]], links: [[:ipv4, '9.9.9.9', 'resolves to', 5, false], [:ipv4, '104.16.1.1', 'resolves to', 5, true]]),
      report(:domain, 'b.com', facts: [['registrar', 'big one', 0.5], ['ownership token', 'verify=1', 5]], links: [[:ipv4, '9.9.9.9', 'used to resolve to', 4, false], [:ipv4, '104.16.1.1', 'resolves to', 5, true]]),
      report(:domain, 'c.com', facts: [['registrar', 'Big One', 0.5]])
    ])
    assert_equal ['strong', 'strong', 'weak', 'weak'], ties.map(&:strength)
    assert_equal ['verify=1', '9.9.9.9'], ties.first(2).map(&:value)
    assert_equal({ 'domain:a.com' => 'resolves to', 'domain:b.com' => 'used to resolve to' }, ties[1].how)
    assert_equal 3, ties.find { |t| t.what == 'registrar' }.how.size
  end

  def test_one_lukewarm_source_does_not_undo_the_sure_ones
    named = ->(v, s) { report(:domain, v, leads: [['WannaCry', :malware, s]]) }
    assert_equal ['some'], Ties.find([named['a.com', 3], named['b.com', 3], named['c.com', 0.2]]).map(&:strength)
    assert_equal ['weak'], Ties.find([named['a.com', 3], named['c.com', 0.2]]).map(&:strength)
  end

  def test_one_leading_to_the_other_counts_unless_the_trail_already_says_so
    a = report(:domain, 'a.com', links: [[:ipv4, '9.9.9.9', 'resolves to', 5, false]])
    alone = report(:ipv4, '9.9.9.9')
    assert_equal ['9.9.9.9'], Ties.find([a, alone]).map(&:value)
    assert_empty Ties.find([a, report(:ipv4, '9.9.9.9', from: a.id)])
  end

  def test_a_case_comes_back_the_way_it_was
    k = Case.new('My case / 1', dir: @dir)
    k.add(look(WANNACRY))
    k.add(look(SWITCH))
    k.reports[1].from = k.reports[0].id
    k.save
    again = Case.new('My case / 1', dir: @dir)
    assert_equal k.reports.map(&:to_h), again.reports.map(&:to_h)
    assert_equal 'WannaCry', again.reports[0].leads[0].name
    assert_equal :bad, again.reports[0].facts.find { |f| f.label == 'ransom payments' }.tone
    assert_equal [['My-case-1', 2]], Case.all(@dir).map { |n, _, c| [n, c] }
    assert_raises(ArgumentError) { Case.new('../..', dir: @dir) }
  end

  # ---- your own words ----

  def mine(name = 'mine')
    Case.new(name, dir: @dir).tap do |k|
      k.add(report(:domain, 'a.com', facts: [['registered', '2026-12-01', 0.5]]))
      k.add(report(:domain, 'b.com', facts: [['registered', '2026-12-02', 0.5]]))
    end
  end

  def test_what_you_say_is_kept_and_survives_looking_again
    k = mine
    k.note('domain:a.com', text: "two\nlines \e[31mred", verdict: 'malicious')
    k.align('domain:a.com', 'UNC-TEST-1', sure: 'moderate', why: 'same kit')
    k.align('domain:a.com', 'unc-test-1', sure: 'high', why: 'surer now')
    k.draw('domain:a.com', 'ipv4:9.9.9.9', 'saw it in the config')
    k.arrange('domain:a.com' => [1.234, -5], 'domain:b.com' => ['x', 1]) rescue assert_kind_of(ArgumentError, $!)
    k.arrange('domain:a.com' => [1.234, -5])
    k.describe(title: 'December', author: 'me', tlp: 'TLP:AMBER', words: 'It was them.')
    k.add(report(:domain, 'a.com'))
    k.save
    k = Case.new('mine', dir: @dir)
    assert_equal ["two\nlines red", 'malicious'], [k.text('domain:a.com'), k.verdict('domain:a.com')]
    assert_equal [%w[unc-test-1 high]], k.aligned['domain:a.com'].map { |a| a.values_at('to', 'sure') }
    assert_equal ['saw it in the config', [1.2, -5.0], 'December', 'TLP:AMBER'], [k.drawn[0]['why'], k.places['domain:a.com'], k.title, k.about['tlp']]
    [-> { k.note('domain:zzz.com', text: 'x') }, -> { k.align('domain:a.com', ' ') }, -> { k.align('domain:a.com', 'x', sure: 'very') }, -> { k.draw('domain:a.com', 'domain:a.com', 'x') }, -> { k.describe(tlp: 'TLP:PINK') }].each { |f| assert_raises(ArgumentError, &f) }
    k.note('domain:a.com', text: '', verdict: 'none')
    assert_nil k.notes['domain:a.com']
    k.remove('domain:a.com')
    assert_equal [{}, []], [k.aligned, k.drawn]
  end

  def test_alignments_tie_things_as_strongly_as_you_were_sure
    k = mine
    %w[a b].each { |x| k.align("domain:#{x}.com", 'Them', sure: 'high') }
    t = k.ties.find { |x| x.what == 'aligned with' }
    assert_equal %w[strong Them], [t.strength, t.value]
    k.unalign('domain:b.com', 'them')
    assert_nil k.ties.find { |x| x.what == 'aligned with' }
  end

  def test_two_programs_on_one_case_lose_nothing
    mine.tap { |k| k.note('domain:a.com', text: 'first') }.save
    one, two = Case.new('mine', dir: @dir), Case.new('mine', dir: @dir)
    one.add(report(:ipv4, '1.1.1.1'))
    one.save
    File.utime(Time.now + 5, Time.now + 5, one.path)
    two.remove('domain:b.com')
    two.add(report(:ipv4, '2.2.2.2'))
    two.save
    assert_equal %w[1.1.1.1 2.2.2.2 a.com], Case.new('mine', dir: @dir).reports.map(&:value).sort
  end

  def test_taking_out_the_last_one_sticks
    k = mine
    k.save
    %w[a b].each { |x| k.remove("domain:#{x}.com") }
    k.save
    assert_empty Case.new('mine', dir: @dir).reports
  end

  def test_renaming_and_deleting_take_the_reports_along
    k = mine('old [1]*')
    k.save
    Write.save(k, 'html', 'x')
    mine('other').save
    assert_raises(ArgumentError) { k.rename('other') }
    k.rename('new')
    assert_equal ['new.html'], Dir.children("#{@dir}/reports")
    assert_equal %w[new other], Case.all(@dir).map(&:first).sort
    k.delete
    assert_equal [['other'], []], [Case.all(@dir).map(&:first), Dir.children("#{@dir}/reports")]
  end

  def test_a_lookup_cut_short_says_so
    k = mine
    k['domain:a.com'].mark('RDAP', :asking)
    k.save
    assert_match(/closed before/, Case.new('mine', dir: @dir)['domain:a.com'].failed['RDAP'])
    refute Case.new('mine', dir: @dir)['domain:a.com'].busy?
  end

  def test_other_cases_remember
    k = mine('one')
    k.note('domain:a.com', verdict: 'malicious')
    k.align('domain:a.com', 'Them', sure: 'low')
    k.add(report(:domain, 'c.com', links: [[:ipv4, '9.9.9.9', 'resolves to', 5, false], [:ipv4, '104.16.1.1', 'resolves to', 5, true]]))
    k.save
    File.write("#{@dir}/broken.json", '{')
    m = Memory.new(@dir)
    s = m.seen('domain:a.com').first
    assert_equal ['one', 'looked up', 'malicious', 'Them'], [s.case_name, s.how, s.verdict, s.aligned[0]['to']]
    assert_equal ['resolves to, from c.com'], m.seen('ipv4:9.9.9.9').map(&:how)
    assert_empty m.seen('ipv4:104.16.1.1'), 'what everyone shares says nothing'
    assert_empty m.seen('domain:a.com', except: 'one')
    assert_equal [['one', 'domain:a.com']], m.under('them').map { |c, id, _| [c, id] }
    assert_equal ['Them'], m.names
  end

  def test_the_timeline
    k = mine
    k.add(report(:btc, 'x', facts: [['first active', 'before 2020-02-02', 1], ['archived', 'first 2017-05-13, last 2026-12-18', 0], ['report', 'Seen 2001-01-01 (someone, 2026-03-12, 2 indicators)', 0], ['registered', '2026-99-99', 0]]))
    e = Timeline.events(k.reports)
    assert_equal ['2017-05-13 first archived', '2020-02-02 already active, or earlier', '2026-03-12 report on OTX', '2026-12-01 registered', '2026-12-02 registered', '2026-12-18 last archived'], e.map { |x| "#{x.on} #{x.what}" }
    assert_equal [%w[domain:a.com domain:b.com]], Timeline.together(e).map { |g| g.map(&:id) }
  end

  def test_the_trail_is_a_tree_and_survives_a_removal
    k = Case.new('t', dir: @dir)
    k.add(report(:domain, 'a.com'))
    k.add(report(:domain, 'z.com'))
    k.add(report(:ipv4, '1.1.1.1', from: 'domain:a.com'))
    k.add(report(:domain, 'b.com', from: 'ipv4:1.1.1.1'))
    assert_equal [['a.com', 0], ['1.1.1.1', 1], ['b.com', 2], ['z.com', 0]], k.tree.map { |r, d| [r.value, d] }
    k.remove('ipv4:1.1.1.1')
    assert_equal [['a.com', 0], ['b.com', 1], ['z.com', 0]], k.tree.map { |r, d| [r.value, d] }
    # Going round in a circle doesn't lose anybody.
    k['domain:a.com'].from = 'domain:b.com'
    assert_equal 3, k.tree.size
  end

  def test_writing_it_up_defangs_everything
    k = Case.new('w', dir: @dir)
    k.add(look(SWITCH))
    k.add(look(WANNACRY))
    md = Write.markdown(k)
    k.add(report(:domain, 'evil.com', facts: [['name server', 'NS1.evil-dns.net', 4], ['DMARC reports to', 'boss@evil.com', 1], ['page title', 'See http://evil.com/x now', 1]]))
    md = Write.markdown(k)
    assert_includes md, 'iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea[.]com'
    ['NS1[.]evil-dns[.]net', 'boss[@]evil[.]com', 'See hxxp[://]evil[.]com/x now'].each { |s| assert_includes md, s.gsub(/([\[\]])/, '\\\\\1') }
    refute_match(/(?<!\\\])\.(?:com|net)\b/, md.lines.grep_v(/web\.archive\.org|mempool|Everything|scout/).join.gsub(/\\?\[\.\\?\]/, '[]'))
    assert_includes md, '**WannaCry**'
    assert_includes md, 'graph LR'
    rows = md.lines.grep(/\A\|/)
    assert(rows.all? { |l| l.gsub('\\|', '').count('|').between?(4, 5) }, 'every table row has its columns')
  end

  def test_watching_says_what_changed_and_not_who_was_down
    w = Watch.new("#{@dir}/w.json")
    w.add(look(SWITCH))
    assert_empty w.update(look(SWITCH))
    moved = { /type=A&/ => JSON.generate(Answer: [{ type: 1, data: '203.0.114.7' }]) }
    assert_equal ['new resolves to: 203.0.114.7'], w.update(look(SWITCH, moved)).grep(/resolves/)
    assert_empty w.update(look(SWITCH, moved)), 'said once'
    down = moved.merge(/rdap/ => Fetch::Failed.new('down'), /urlscan/ => Fetch::Failed.new('down'))
    assert_empty w.update(look(SWITCH, down)), 'silence is not news'
    assert_equal ["domain:#{SWITCH}"], Watch.new("#{@dir}/w.json").ids
  end

  def test_old_answers_go_and_nothing_else_does
    old, fresh, other = "#{@dir}/#{'a' * 32}", "#{@dir}/#{'b' * 32}", "#{@dir}/keep.me"
    [old, fresh, other].each { |f| File.write(f, 'x') }
    [old, other].each { |f| File.utime(Time.now - 101 * 86_400, Time.now - 101 * 86_400, f) }
    Fetch.tidy(@dir)
    assert_equal [false, true, true], [old, fresh, other].map { |f| File.exist?(f) }
    assert_nil Fetch.tidy('/nonexistent')
  end

  def test_fetch_remembers_and_falls_back
    f = Fetch.new(@dir)
    n = 0
    f.define_singleton_method(:ask) { |*| "answer #{n += 1}" }
    assert_equal ['answer 1', 'answer 1'], [f.get('https://x.example'), f.get('https://x.example')]
    assert_equal 'answer 2', f.get('https://x.example', json: { a: 1 }), 'another question'
    f.define_singleton_method(:ask) { |*| raise Fetch::Failed, 'down' }
    assert_equal 'answer 1', f.get('https://x.example', ttl: 0, keep: true)
    assert_raises(Fetch::Failed) { f.get('https://x.example', ttl: 0) }
    f.define_singleton_method(:ask) { |*| raise Fetch::Missing, 'nothing known' }
    2.times { assert_raises(Fetch::Missing) { f.get('https://y.example') } }
    assert_raises(Fetch::Failed) { Fetch.new(@dir).send(:request, 'http://plain.example', {}, nil, nil) }
  end
end
