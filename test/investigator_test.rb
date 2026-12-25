# frozen_string_literal: true

require 'net/http'
require_relative 'helper'
require_relative '../lib/scout/window'

# The AI's side of things, with a stand-in for the claude command that does exactly what each
# test tells it to, including what it shouldn't.
class InvestigatorTest < ScoutTest
  FAKE = File.expand_path('fixtures/claude', __dir__)

  def setup
    super
    @env = ENV.to_h.slice('FAKE_LOG', 'FAKE_PLAN', 'CLAUDECODE', 'XDG_DATA_HOME')
    ENV.update('FAKE_LOG' => "#{@dir}/log", 'FAKE_PLAN' => "#{@dir}/plan", 'CLAUDECODE' => '1', 'XDG_DATA_HOME' => @dir)
  end

  def teardown
    @thread&.kill
    %w[FAKE_LOG FAKE_PLAN CLAUDECODE XDG_DATA_HOME].each { |k| ENV[k] = @env[k] }
    super
  end

  def window(yaml = '', name: 'w')
    h = hunt({}, "ai: { command: '#{RbConfig.ruby} #{FAKE}' }\n#{yaml}")
    @w = Window.new(h, h, Case.new(name, dir: @dir), watch: Watch.new("#{@dir}/w.json"))
    @thread = @w.listen
    [SWITCH, '+14155550123'].each { |x| @w.look(*IOC.identify(x)) }
    @w.kase.reports.each { |r| (r.threads || []).each(&:join) }
    @w
  end

  # Runs a plan: a proc that gets tool.(name, args) and gives back what the test wants to see.
  def run_plan(plan, w: window, **opts)
    File.write("#{@dir}/plan", plan)
    ai = w.investigate(**opts)
    ai.wait
    100.times { sleep 0.01 if ai.desk.findings && w.kase.asked.empty? }
    [ai, (JSON.parse(File.read("#{@dir}/log.out")) rescue nil)]
  end

  GOOD = <<~RUBY
    ->(tool, _) {
      over, = tool['case_overview']
      read, = tool['read_indicator', { id: over['indicators'][0]['id'] }]
      ref = read['facts'].find { |f| f['what'] == 'registered' }['ref']
      done, wrong = tool['hand_in', { answer: 'It was them.', claims: [{ says: 'Old name', sure: 'low', refs: [ref], against: 'nothing much' }],
        alignments: [{ id: over['indicators'][0]['id'], to: 'Lazarus Group', sure: 'moderate', why: 'kill switch', refs: [ref] }], next: ['look harder'] }]
      [over, read, done, wrong]
    }
  RUBY

  def test_it_works_a_case_and_its_findings_stay_suggestions
    ai, (over, read, done,) = run_plan(GOOD, question: 'who?')
    assert_equal [:done, 'claude-fake-1', 0.12], [ai.state, ai.model, ai.cost]
    assert done['accepted']
    assert_equal 'WannaCry', read['named'][0]['name']
    f = @w.kase.asked[0]
    assert_equal ['who?', 'It was them.', 'registered', "domain:#{SWITCH}"], [f['question'], f['answer'], *f['claims'][0]['refs'][0].values_at('label', 'id')]
    assert_empty @w.kase.aligned, 'nothing is yours until you say so'
    refute_includes Write.report(@w.kase), 'It was them.'
    @w.api_keep('at' => f['at'], 'what' => 'alignment', 'n' => 0)
    assert_equal [['Lazarus Group', 'moderate', 'claude']], @w.kase.aligned["domain:#{SWITCH}"].map { |a| a.values_at('to', 'sure', 'by') }
    assert_includes Write.report(@w.kase), 'suggested by an AI'
    assert_equal 1, Case.new('w', dir: @dir).asked.size
    refute_includes JSON.generate([over, read]), '4155550123'
    assert_includes JSON.generate(over), 'kept from you'
  end

  def test_the_command_gets_nothing_but_the_desk
    run_plan(GOOD)
    log = JSON.parse(File.read("#{@dir}/log"))
    a = log['args']
    assert_equal ['', '', 'mcp__scout', 'dontAsk'], ['--tools', '--setting-sources', '--allowedTools', '--permission-mode'].map { |f| a[a.index(f) + 1] }
    %w[--strict-mcp-config --restricted --no-session-persistence].each { |f| assert_includes a, f }
    refute(a.any? { |x| x.include?(@w.instance_variable_get(:@ai).key) }, 'the key is not on a command line')
    assert_empty log['env'] - ['CLAUDE_CODE_OAUTH_TOKEN']
    refute Dir.exist?(log['dir']), 'and it worked in an empty folder that is gone now'
  end

  def test_what_is_private_stays_out_however_it_is_reached
    w = window
    w.look(:aws_access_key_id, 'ASIAQNZGKIQY56JQ7WML')
    w.look(:aws_access_key_id, 'ASIAQNZGKIQYZZZZZZZZ')
    w.kase.reports.each { |r| r.threads.each(&:join) }
    w.look(:aws_account_id, '029608264753', from: 'aws_access_key_id:ASIAQNZGKIQY56JQ7WML', rel: 'belongs to account')
    w.kase.reports.each { |r| r.threads.each(&:join) }
    w.kase.note('aws_access_key_id:ASIAQNZGKIQY56JQ7WML', text: 'found in the repo')
    w.kase.align('aws_access_key_id:ASIAQNZGKIQY56JQ7WML', 'Them')
    w.kase.draw('aws_access_key_id:ASIAQNZGKIQY56JQ7WML', "domain:#{SWITCH}", 'same place')
    _, log = run_plan(<<~RUBY, w: w, notes: true)
      ->(tool, _) {
        over, = tool['case_overview']
        [over, *over['indicators'].map { |i| tool['read_indicator', { id: i['id'] }] }, tool['search_case', { text: 'account' }], tool['search_case', { text: 'ASIAQ' }]]
      }
    RUBY
    said = JSON.generate(log)
    assert_includes said, 'aws_access_key_id:hidden-'
    assert_includes said, '029608264753'
    refute_match(/56JQ7WML|ZZZZZZZZ|4155550123/, said)
  end

  # What a page title could talk it into.
  def test_it_cannot_look_up_what_scout_did_not_find
    _, log = run_plan(<<~RUBY)
      ->(tool, ask) {
        ['domain:secrets-from-the-case.evil.com', 'secrets.evil.com', 'phone_number:+14155559999', 'url:https://evil.com/?q=case', 'ipv4:10.0.0.1'].map { |i| tool['look_up', { ids: [i], why: 'x' }] } +
          [tool['run', { cmd: 'id' }], tool['do_look_up', {}], tool['instance_eval', { a: 1 }], tool['look_up', { ids: [], why: '' }], tool['look_up', { ids: ['a'] * 9, why: '' }]]
      }
    RUBY
    assert(log.all? { |_, wrong| wrong }, log.inspect)
    assert_equal 2, @w.kase.reports.size
    assert_empty @fetch.asked.grep(/secrets|q=case/)
  end

  def test_it_can_follow_what_scout_found_until_it_runs_out
    ai, log = run_plan(<<~RUBY, limit: 2)
      ->(tool, _) {
        read, = tool['read_indicator', { id: 'domain:#{SWITCH}' }]
        ids = read['links'].map { |l| l['id'] }.first(3)
        [tool['look_up', { ids: ids.first(2), why: 'settles it' }], tool['look_up', { ids: [ids[2]], why: 'one more' }], tool['look_up', { ids: ids.first(1), why: 'again' }]]
      }
    RUBY
    assert_equal [false, true, false], log.map(&:last)
    assert_equal 0, log[0][0]['lookups_left']
    assert_match(/only 0 lookups left/, log[1][0]['problem'])
    assert_equal 4, @w.kase.reports.size
    assert_equal "domain:#{SWITCH}", @w.kase.reports.last.from
    assert_equal [:failed, 'settles it'], [ai.state, ai.desk.steps.find { |s| s[:kind] == :look }[:says]]
    assert_match(/without handing anything in/, ai.problem)
  end

  def test_claims_have_to_stand_on_something
    _, log = run_plan(<<~RUBY)
      ->(tool, _) {
        tool['read_indicator', { id: 'domain:#{SWITCH}' }]
        c = { says: 'x', sure: 'high', refs: ['R1'] }
        [{ answer: 'a', claims: [] }, { answer: '', claims: [c] }, { answer: 'a', claims: [c.merge(refs: ['R999'])] }, { answer: 'a', claims: [c.merge(refs: [])] }, { answer: 'a', claims: [c.merge(sure: 'certain')] },
         { answer: 'a', claims: [c], alignments: [{ id: 'domain:made-up.com', to: 'X', sure: 'low', why: 'y', refs: ['R1'] }] }, { answer: 'a', claims: [c] }, { answer: 'again', claims: [c] }].map { |a| tool['hand_in', a] }
      }
    RUBY
    assert_equal [true, true, true, true, true, true, false, true], log.map(&:last)
    assert_match(/no R999/, log[2][0]['problem'])
  end

  def test_your_notes_are_shared_only_when_you_say
    plan = "->(tool, _) { tool['case_overview'] }"
    w = window
    w.kase.note("domain:#{SWITCH}", text: 'my secret hunch')
    refute_includes run_plan(plan, w: w)[1].to_s, 'secret hunch'
    assert_includes run_plan(plan, w: w, notes: true)[1].to_s, 'secret hunch'
  end

  def test_when_it_may_not_or_cannot
    w = window("mode: local\n", name: 'local')
    assert_match(/local mode/, assert_raises(ArgumentError) { w.investigate }.message)
    w = window
    w.kase.describe(tlp: 'TLP:RED')
    assert_match(/TLP:RED/, assert_raises(ArgumentError) { w.investigate }.message)
    ai = run_plan(GOOD, w: w, sure: true)[0]
    assert_equal [:done, nil], [ai.state, ai.problem]
    w.kase.describe(tlp: '')
    h = hunt({}, "ai: { command: /nonexistent/claude }\n")
    assert_match(/isn't here/, assert_raises(ArgumentError) { Window.new(h, h, w.kase).investigate }.message)
    assert_match(/nothing in the case/, assert_raises(ArgumentError) { Window.new(h, h, Case.new('empty', dir: @dir)).investigate }.message)
  end

  def test_more_tools_than_it_should_have_ends_it
    ENV['FAKE_TOOLS'] = 'Bash,Read'
    ai, = run_plan(GOOD)
    assert_equal :failed, ai.state
    assert_match(/Bash, Read/, ai.problem)
    assert_empty @w.kase.asked
  ensure
    ENV.delete('FAKE_TOOLS')
  end

  def test_stopping_it
    w = window
    File.write("#{@dir}/plan", '->(_, _) { sleep 30 }')
    ai = w.investigate
    sleep 0.05 until ai.model
    assert_match(/still working/, assert_raises(ArgumentError) { w.investigate }.message)
    began = Time.now
    ai.stop
    ai.wait
    assert_equal :stopped, ai.state
    assert_operator Time.now - began, :<, 5
  end

  def test_its_door_opens_only_for_it
    w = window
    post = ->(key, body = { list: true }) { Net::HTTP.start('127.0.0.1', w.port) { |c| c.post('/api/ai', JSON.generate(body), 'X-Scout-Key' => key) }.code }
    assert_equal '403', post[w.key], 'nobody is investigating'
    File.write("#{@dir}/plan", '->(_, _) { sleep 30 }')
    ai = w.investigate
    assert_equal %w[403 200], [post[w.key], post[ai.key]]
    other = Net::HTTP.start('127.0.0.1', w.port) { |c| c.get('/api/state', 'X-Scout-Key' => ai.key) }.code
    assert_equal '403', other, "its key doesn't open anything else"
    ai.stop
    ai.wait
    assert_equal '403', post[ai.key]
  end
end
