# frozen_string_literal: true

require_relative 'helper'
require 'open3'
require_relative '../lib/scout/view'
require_relative '../lib/scout/cli'

class ScreenTest < ScoutTest
  SIZES = [[44, 12], [60, 15], [80, 24], [95, 30], [96, 30], [140, 42], [230, 70]].freeze

  def view(*things, yaml: '')
    v = View.new(hunt({}, yaml), Case.new('t', dir: @dir), watch: Watch.new("#{@dir}/w.json"))
    v.define_singleton_method(:browse) { |url| (@browsed ||= []) << url }
    v.define_singleton_method(:browsed) { @browsed || [] }
    things.each { |t| v.take(t) }
    settle(v)
  end

  def settle(v)
    v.kase.reports.each { |r| r.threads.each(&:join) }
    v
  end

  def assert_fits(v, what)
    SIZES.each do |c, r|
      lines = v.render(c, r)
      assert_equal r, lines.size, "#{what} #{c}x#{r}: rows"
      lines.each_with_index { |l, y| assert_equal c, Text.width(Style.strip(l)), "#{what} #{c}x#{r} line #{y}: #{Style.strip(l).inspect}" }
    end
  end

  def test_everything_fits_every_window
    v = view
    assert_fits v, 'empty'
    "日本 evil.com #{'x' * 300}".each_char { |c| v.press(c) }
    assert_fits v, 'typing'
    v = view(SWITCH, WANNACRY, '185.220.101.1', LOCKBIT, 'Scattered Spider', 'CVE-2024-3094', RONIN, "https://#{SWITCH}/#{'a' * 300}", 'nothing known')
    v.kase.reports.each { |r| v.show(r.id) || assert_fits(v, r.value) }
    v.press('G') && assert_fits(v, 'the end')
    [:tab, '?', 'x', 't', 'G'].each { |k| v.press(k) || assert_fits(v, k.inspect) }
  end

  def test_enter_hunts_what_is_picked_and_the_trail_remembers
    v = view(WANNACRY)
    v.render(140, 42)
    v.press('3')
    want = v.row.value
    v.press(:enter)
    assert_equal ['btc:13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94', "btc:#{want}"], v.kase.reports.map(&:id)
    assert_equal v.kase.reports[0].id, v.kase.reports[1].from
    v.press('K')
    assert_equal WANNACRY, v.current.value
  end

  def test_a_pasted_report_becomes_a_list_to_pick_from
    v = view
    v.press([:paste, "wallet #{WANNACRY}, site hxxps://#{SWITCH.sub('.com', '[.]com')}/a and #{SAMPLE}"])
    assert_equal :paste, v.current.type
    assert_equal 3, v.current.links.size
    v.press('a')
    v.press(:enter)
    settle(v)
    assert_equal 4, v.kase.reports.size
    v.press('t')
    assert_includes Style.strip(v.render(140, 42).join), 'named as: WannaCry'
    v.press([:paste, 'hello there, nothing in this one at all, only a long line of words that goes on and on'])
    assert_match(/nothing in there/, v.status)
  end

  def test_the_indicator_is_never_opened
    v = view("https://#{SWITCH}/x", SWITCH, LOCKBIT, WANNACRY, SAMPLE)
    v.kase.reports.map(&:id).each do |id|
      v.show(id)
      v.render(140, 42)
      v.picks.size.times { v.press('o') || v.press('j') }
    end
    refute_empty v.browsed
    assert_empty v.browsed.map { |u| URI(u).host } - %w[ransomwhe.re www.ransomware.live web.archive.org otx.alienvault.com]
  end

  def test_carefulness_goes_round
    v = view(yaml: "mode: quiet\n")
    v.press(:escape)
    v.press('m')
    assert_match(/local/, v.status)
    v.take(SWITCH)
    settle(v)
    assert_empty @fetch.told
  end

  def test_copying
    v = view(SWITCH)
    copied = nil
    Clipboard.singleton_class.alias_method(:real_copy, :copy)
    Clipboard.define_singleton_method(:copy) { |t| copied = t }
    v.press(:tab)
    v.press('d')
    assert_equal 'iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea[.]com', copied
    v.press('y')
    assert_equal SWITCH, copied
  ensure
    Clipboard.singleton_class.alias_method(:copy, :real_copy)
  end

  def test_your_own_words
    v = view(SWITCH)
    v.press('V')
    assert_equal 'malicious', v.kase.verdict("domain:#{SWITCH}")
    v.press('A')
    'Lazarus Group, high, kill switch'.each_char { |c| v.press(c) }
    assert_includes Style.strip(v.render(140, 42).join), 'align with'
    v.press(:enter)
    v.press('N')
    v.press([:paste, "sinkholed\nsince 2017"])
    v.press(:enter)
    screen = Style.strip(v.render(140, 42).join)
    ['Your take', 'Malicious', 'Aligned with Lazarus Group, high confidence. kill switch', 'sinkholed since 2017'].each { |s| assert_includes screen, s }
    assert_equal 1, v.kase.reports.size, 'nothing got looked up on the way'
    v.press('N')
    v.press(:escape)
    v.press('/')
    assert_includes Style.strip(v.render(140, 42).join), 'look up'
  end

  def test_keys_from_the_terminal
    p = ->(s) { Tui.parse(s.b) }
    assert_equal [[:up, 'j', :tab, :enter, :escape], ''.b], p.call("\e[Aj\t\r\e")
    assert_equal [[[:paste, "a\nb"], 'q'], ''.b], p.call("\e[200~a\r\nb\e[201~q")
    half = p.call("j\e[200~still arr")
    assert_equal ['j'], half[0]
    assert_equal [[[:paste, 'still arriving']], ''.b], Tui.parse(half[1] + "iving\e[201~".b)
  end

  # ---- the command line, in a home of its own and asking nobody ----

  BIN = File.expand_path('../bin/scout', __dir__)

  def scout(*args, stdin: '')
    env = { 'XDG_CONFIG_HOME' => @dir, 'XDG_CACHE_HOME' => @dir, 'XDG_DATA_HOME' => @dir }
    Open3.capture3(env, BIN, *args, stdin_data: stdin)
  end

  def test_reading_only_lists
    out, = scout('read', '-d', stdin: 'hxxp://evil[.]com/x and 1.2.3.4')
    assert_equal "hxxp[://]evil[.]com/x\n1[.]2[.]3[.]4\n", out
    out, = scout('read', '--json', stdin: 'evil.com')
    assert_equal({ 'domain' => ['evil.com'] }, JSON.parse(out))
  end

  def test_looking_up_something_private
    out, _, st = scout('-l', '10.0.0.1')
    assert_includes out, 'private, so nobody outside knows'
    refute_includes out, "\e["
    assert st.success?
  end

  def test_the_rest_of_the_commands
    assert_includes scout('help')[0], 'scout read'
    assert_equal IOC::KINDS.size, scout('kinds')[0].lines.size
    out, = scout('sources')
    assert_includes out, 'never contacted'
    assert_includes scout('cases')[0], 'No cases yet'
    assert_includes scout('watch')[0], 'Watching nothing'
    _, err, st = scout('case', 'nope', '--md')
    assert_equal 1, st.exitstatus
    assert_includes err, 'no case called nope'
    assert_equal 1, scout('timer')[2].exitstatus
  end

  def test_check_tells_about_changes_once
    w = Watch.new("#{@dir}/scout/watch.json")
    w.add(look('10.0.0.1'))
    out, = scout('check', '-l')
    assert_empty out
  end

  def test_the_example_config_is_the_defaults
    c = Config.new(CLI::EXAMPLE)
    assert_nil c.problem
    assert_equal ['all', [], false], [c.mode, c.skip, c.key_set?('otx')]
  end
end
