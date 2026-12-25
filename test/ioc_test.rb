# frozen_string_literal: true

require 'minitest/autorun'
require_relative '../lib/scout/ioc'

class IOCTest < Minitest::Test
  I = Scout::IOC
  def got(text, **opts) = I.extract(text, **opts).group_by(&:type).transform_values { |hs| hs.map(&:value) }

  # Public addresses everyone in the field has seen: WannaCry's wallet, the Ronin thief's,
  # LockBit's old site, USDT's contract on Tron.
  WANNACRY = '13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94'
  RONIN = '0x098B716B8Aaf21512996dC57EB0615e2383E2f96'
  LOCKBIT = 'lockbitapt2yfbt7lchxejug47kmqvqqxvvjpqkmevv4l3azl3gy6pyd.onion'
  USDT = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'

  def test_what_one_thing_is
    {
      'hxxps://evil[.]com/a' => [:url, 'https://evil.com/a'], 'evil[.]com/a?b=1' => [:url, 'http://evil.com/a?b=1'],
      ' Evil[.]Com ' => [:domain, 'evil.com'], '1.2.3[.]4' => [:ipv4, '1.2.3.4'], '2001:DB8::1' => [:ipv6, '2001:db8::1'],
      '10.1.2.3/8' => [:cidr, '10.0.0.0/8'], '2001:db8::/32' => [:cidr, '2001:db8::/32'], 'AS13335' => [:asn, 'AS13335'],
      'bad[at]evil[.]com' => [:email, 'bad@evil.com'], '00-1A-2B-3C-4D-5E' => [:mac, '00:1a:2b:3c:4d:5e'],
      'd41d8cd98f00b204e9800998ecf8427e' => [:md5, 'd41d8cd98f00b204e9800998ecf8427e'],
      'cve-2024-3094' => [:cve, 'CVE-2024-3094'], 'T1059.001' => [:attack, 'T1059.001'], 'rundll32.exe' => [:file, 'rundll32.exe'],
      WANNACRY => [:btc, WANNACRY], RONIN => [:eth, RONIN.downcase], USDT => [:trx, USDT], LOCKBIT => [:onion, LOCKBIT],
      "0x#{'ab' * 32}" => [:ethtx, "0x#{'ab' * 32}"],
      'Scattered  Spider' => [:name, 'Scattered Spider'], 'APT29' => [:name, 'APT29'], 'FIN7' => [:name, 'FIN7'], 'name:evil.com' => [:name, 'evil.com']
    }.each { |s, want| assert_equal want, I.identify(s), s }
    ['', '   ', 'evil.com and bad.net', "a\nb", '12345', 'x' * 200].each { |s| assert_nil I.identify(s), s.inspect }
  end

  def test_wallets_by_their_checksums
    {
      btc: ['bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', 'BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4', '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy',
            'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr'],
      ltc: ['LVXXmgcVYBZAuiJM3V99uG48o3yG89h2Ph'], doge: ['D7Y55r6Yoc1G8EECxkQ6SuSjTgGJJ7M6yD'],
      xmr: ['44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A']
    }.each { |k, list| list.each { |a| assert_equal k, Scout::Coins.kind(a), a } }
    # One character off is a typo, not a wallet.
    assert_nil Scout::Coins.kind(WANNACRY.sub('dhx', 'dhy'))
    assert_nil Scout::Coins.kind('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5')
    assert_nil Scout::Coins.kind(RONIN.sub('B716', 'b716'))
    refute Scout::Coins.onion?(LOCKBIT.sub('lockbit', 'lockbat'))
    assert_equal [:sol, '9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM'], I.identify('9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM')
  end

  def test_everything_out_of_a_messy_report
    g = got(<<~TXT)
      The crew moved to hxxps://login-evil[.]com/kit.zip (185.220.101[.]1, AS208294, block 185.220.101.0/24).
      Payment went to #{WANNACRY}, then #{RONIN}. Site: http://#{LOCKBIT}/post/1.
      Dropper setup.exe, #{'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'}; see T1566.002 and CVE-2024-3094.
    TXT
    assert_equal ['https://login-evil.com/kit.zip', "http://#{LOCKBIT}/post/1"], g[:url]
    assert_equal ['185.220.101.1'], g[:ipv4]
    assert_equal ['185.220.101.0/24'], g[:cidr]
    assert_equal ['AS208294'], g[:asn]
    assert_equal [WANNACRY], g[:btc]
    assert_equal [RONIN.downcase], g[:eth]
    assert_equal ['setup.exe'], g[:file]
    assert_equal %w[T1566.002], g[:attack]
    assert_equal 1, g[:sha256].size
    assert_nil g[:domain]
  end

  def test_defanged_in_every_common_way
    ['hxxps://evil[.]com/a', 'hXXps://evil[.]com/a', 'https[:]//evil[.]com/a', 'https[://]evil[.]com/a',
     'hxxps[:]//evil(.)com/a', 'https://evil{.}com/a', 'hxxps://evil[dot]com/a', 'https://evil (dot) com/a'].each do |s|
      assert_equal ['https://evil.com/a'], got(s)[:url], s
    end
  end

  def test_urls_stop_where_the_sentence_does
    assert_equal ['http://evil.com/x'], got('See http://evil.com/x.')[:url]
    assert_equal ['http://evil.com/x'], got('(http://evil.com/x)')[:url]
    assert_equal ['http://evil.com/a_(b)'], got('http://evil.com/a_(b)')[:url]
    assert_equal %w[evil.com worse.net], got('http://evil.com/x and bad@worse.net', hosts: true)[:domain]
    assert_equal [LOCKBIT], got("http://#{LOCKBIT}/a", hosts: true)[:onion]
  end

  def test_what_is_not_an_indicator
    ['foo.notatld', 'i.e. this, e.g. that', 'version 1.2.3', '999.1.1.1', 'build 1.2.3.4.5', 'at 12:34:56 today', 'Foo::Bar', '0' * 64, 'a1' * 17].each do |s|
      assert_empty got(s), s
    end
  end

  def test_files_and_hosts
    g = got('invoice.pdf.exe dropped loader.dll, run_me.sh, README.md and update.zip')
    assert_nil g[:domain]
    assert_equal %w[invoice.pdf.exe loader.dll run_me.sh README.md update.zip], g[:file]
    assert_equal ['microsoft-office.zip'], got('microsoft-office[.]zip')[:domain]
    assert_equal ['transfer.sh'], got('transfer.sh')[:domain]
    assert_equal ['evil.pl'], got('evil.pl')[:domain]
  end

  def test_defang_round_trips
    { url: 'https://evil.com:8080/a.b?c=d.e', domain: 'a.evil.com', ipv4: '1.2.3.4', email: 'x.y@evil.com', ipv6: '2001:db8::1', onion: LOCKBIT }.each do |type, v|
      safe = I.defang(type, v)
      refute_equal v, safe
      assert_equal v, I.refang(safe), "#{type}: #{safe}"
    end
  end

  def test_escape_codes_never_survive
    assert_equal ['http://evil.com/a'], got("http://evil.com/a\e[31mred")[:url]
  end

  def test_a_big_messy_paste_is_quick
    text = "noise a.b.c.d.e #{'x' * 200} hxxp://evil[.]com/#{'a' * 50} 1.2.3.4\n" * 1000
    t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    got(text)
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - t, :<, 5
  end
end
