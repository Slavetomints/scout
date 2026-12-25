# frozen_string_literal: true

require 'ipaddr'
require 'set'
require_relative 'tlds'
require_relative 'coins'
require_relative 'kinds'

module Scout
  # What something is, and indicators out of any text: a report, a tweet, a paste, a chat log.
  # Text is refanged first, so hxxps://evil[.]com and evil[dot]com come out as what they are.
  module IOC
    # Every kind there is, with what to call it.
    KINDS = {
      url: 'URL', domain: 'domain', onion: 'onion site', ipv4: 'IPv4', ipv6: 'IPv6', cidr: 'network', asn: 'ASN',
      email: 'email', mac: 'MAC address',
      md5: 'MD5', sha1: 'SHA-1', sha256: 'SHA-256', sha512: 'SHA-512', file: 'file name',
      btc: 'Bitcoin', ltc: 'Litecoin', doge: 'Dogecoin', eth: 'Ethereum', trx: 'Tron', xmr: 'Monero', sol: 'Solana', ethtx: 'Ethereum tx',
      cve: 'CVE', attack: 'ATT&CK technique', name: 'name'
    }.merge(Kinds::ROWS.reject { |r| Kinds::NATIVE.key?(r['name']) }.to_h { |r| [r['name'].to_sym, Kinds.label(r['name'])] }) { |_, mine, _| mine }.freeze
    TYPES = KINDS.keys.freeze
    COINS = %i[btc ltc doge eth trx xmr sol].freeze
    HASHES = %i[md5 sha1 sha256 sha512].freeze

    # Extensions that mean a file.
    FILE_EXTS = %w[
      exe dll sys scr cpl msi msp ps1 psm1 psd1 bat cmd vbs vbe js jse wsf wsh hta lnk jar
      apk ipa dmg pkg deb rpm appimage elf so dylib bin dat tmp iso img vhd vhdx
      zip rar 7z gz tgz xz bz2 tar cab arj ace
      doc docx docm xls xlsx xlsm xlsb ppt pptx pptm rtf pdf one onepkg odt ods
      py pyc sh pl rb php asp aspx jsp go rs c cpp h cs java class war ear
      txt log ini cfg conf yml yaml json xml csv md html htm svg
      mov mp4 mp3 wav avi mkv png jpg jpeg gif bmp ico
    ].to_set.freeze
    # Endings that are a file type and a busy country's TLD too: a domain unless the name
    # looks like a script or a document.
    EITHER = %w[pl rs so sh py md cc].to_set.freeze
    FILEISH = /\A(?:readme|license|changelog|install|setup|run|start|build|main|index|test|script|update|loader|payload|exploit|config)\z/i

    IPV4 = /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d]|\.\d)/
    IPV6 = /(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}(?:[0-9a-f]{1,4}|(?:\d{1,3}\.){3}\d{1,3})?(?![\w:])/i
    URL = %r{\b(?:https?|ftp|sftp|wss?)://[^\s<>"'`{}|\\^]+}i
    EMAIL = /\b[a-z0-9][a-z0-9._%+-]*@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\b/i
    DOMAIN = /(?<![\w@.-])(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}[a-z0-9](?![\w-]|\.[a-z0-9])/i
    HEX = /(?<![0-9a-f])[0-9a-f]{32,128}(?![0-9a-f])/i
    CVE = /\bCVE-\d{4}-\d{4,7}\b/i
    ATTACK = /\b(?:TA\d{4}|T\d{4}(?:\.\d{3})?)\b/
    CIDR4 = %r{#{IPV4}/(?:3[0-2]|[12]?\d)(?![\d.])}
    CIDR6 = %r{(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}/(?:12[0-8]|1[01]\d|\d?\d)(?!\d)}i
    ASN = /\bAS\d{1,10}\b/
    MAC = /(?<![\w:-])(?:[0-9a-f]{2}(?::|-)){5}[0-9a-f]{2}(?![\w:-])/i
    ONION = /(?<![\w@-])(?:[a-z0-9-]+\.)*[a-z2-7]{56}\.onion\b/i
    COIN = /(?<![\w.])(?:0x[0-9a-fA-F]{40}|(?:bc1|ltc1|BC1|LTC1)[0-9A-Za-z]{11,87}|[1-9A-HJ-NP-Za-km-z]{25,106})(?![\w])/
    ETHTX = /(?<!\w)0x[0-9a-f]{64}(?!\w)/i
    FILE = /(?<![\w.\\\/-])[\w-][\w.-]*\.([a-z0-9]{1,9})\b/i

    # One indicator: its type, its value as it should be used (refanged), and where it was.
    Hit = Struct.new(:type, :value, :at)

    module_function

    # Undoes the usual ways of defanging: hxxp, [.], (dot), [:], [at] and the rest.
    def refang(text)
      t = text.dup.force_encoding(Encoding::UTF_8).scrub(' ')
      t.gsub!(/[\u0000-\u0008\u000b-\u001f\u007f]/, ' ') # an indicator never carries an escape code
      t.gsub!(/[\u200b-\u200d\u2060\ufeff]/, '') # zero-width characters
      t.gsub!(/\bh(?:xx|XX|\*\*|tt)p(s?)(?=\s*(?:\[:\]|\[:\/\/\]|:\/\/|:))/i) { "http#{Regexp.last_match(1)}" }
      t.gsub!(/\bfxp(?=s?\s*(?:\[:\]|:\/\/|\[:\/\/\]))/i, 'ftp')
      t.gsub!(/\[:\/\/\]|\[:\]\/\/|\(:\/\/\)/, '://')
      t.gsub!(/\[:\]|\(:\)/, ':')
      t.gsub!(/\s*[\[({](?:\.|dot|DOT|Dot)[\])}]\s*/, '.')
      t.gsub!(/(?<=[\w\])])\\\.(?=\w)/, '.') # evil\.com, but not \\.\pipe
      t.gsub!(/\s*[\[({](?:@|at|AT|At)[\])}]\s*/, '@')
      t
    end

    # The same indicator made safe to paste: hxxp, and [.] for every dot in a host.
    def defang(type, value)
      case type
      when :url
        scheme, rest = value.split('://', 2)
        return value unless rest

        host, path = rest.split('/', 2)
        s = scheme.sub(/\Ahttp/i) { |m| m[0] == 'H' ? 'HXXP' : 'hxxp' }.sub(/\Aftp/i, 'fxp')
        "#{s}[://]#{host.gsub('.', '[.]')}#{path ? "/#{path}" : ''}"
      when :domain, :onion, :ipv4 then value.gsub('.', '[.]')
      when :ipv6 then value.gsub(':', '[:]')
      when :email
        user, host = value.split('@', 2)
        "#{user}[@]#{host.gsub('.', '[.]')}"
      else value
      end
    end

    # What one thing is, as [type, value]. Whatever isn't an indicator is taken for a name: a
    # crew, a family, a tool. Say it outright with "sol:<address>", "file:<name>", "name:<name>".
    def identify(text)
      s = refang(text).strip
      return if s.empty?
      return [:cpe, s] if s.match?(/\Acpe:[2\/]/)
      # A typo in one is still one, and saying so beats calling it a name.
      return [:onion, s.downcase] if s.match?(/\A(?:[a-z2-7]{16}|[a-z2-7]{56})\.onion\z/i)

      if (m = s.match(%r{\A([a-z][a-z0-9_]{1,30}):(?!//)(.+)\z}m)) && (type = Kinds::NATIVE[m[1]] || m[1].to_sym) && TYPES.include?(type)
        return outright(type, text.strip.sub(/\A[a-z][a-z0-9_]+:/, '').strip)
      end
      if (kept = Kinds.webhook(s)) then return kept
      elsif Kinds.repository?(s) then return [:code_repository, s.sub(/(?:\.git)?\/?\z/, '')]
      elsif !s.include?("\n") && (kind = Kinds.by_shape(Kinds::FIRST, s)) then return [kind, s]
      end
      hits = extract(s)
      return [hits[0].type, hits[0].value] if hits.one? && s.length <= hits[0].value.length + 2
      # Ransom notes shout and have spaces: "!!! HOW TO DECRYPT !!!.txt".
      ext = s[/\A[^\\\/:*?"<>|\n]{1,120}\.([A-Za-z0-9]{1,9})\z/, 1]
      return [:file, s] if ext && FILE_EXTS.include?(ext.downcase) && hits.size < 2 && hits.all? { |h| h.type == :file }
      # evil.com/path is a URL that lost its scheme.
      if s.match?(%r{\A[\w.-]+(?::\d+)?/\S*\z}) && (h = extract("http://#{s}")).one? && h[0].type == :url
        host = h[0].value[%r{//([^/:]+)}, 1]
        return [:url, h[0].value] if domain?(host) || host.match?(/\A#{IPV4}\z/)
      end
      return [:sol, s] if Coins.solana?(s) && [/\d/, /[a-z]/, /[A-Z]/].all? { |r| s.match?(r) }
      return if s.include?("\n")

      kind = Kinds.by_shape(Kinds::LAST, s)
      return [kind, s] if kind
      return if s.length > 80 || s.include?("\n") || hits.any? || !s.match?(/[[:alpha:]]/)

      [:name, s.gsub(/\s+/, ' ')]
    end

    # Someone said what it is. They're believed as long as it has the right shape.
    def outright(type, raw)
      return [type, raw] if %i[name file detection_rule].include?(type)

      value = refang(raw).strip
      case type
      when :sol then return Coins.solana?(value) ? [:sol, value] : nil
      when :crypto_wallet then return (c = Coins.kind(value)) ? [c, value] : [type, value]
      when :crypto_transaction then return value.match?(/\A0x\h{64}\z/) ? [:ethtx, value.downcase] : [type, value.match?(/\A\h{64}\z/) ? value.downcase : value]
      when :smart_contract then return [type, value.match?(/\A0x\h{40}\z/) ? value.downcase : value]
      when :saas_webhook, :url then return Kinds.webhook(value) || [type, value] if value.match?(URL)
      when *COINS then return Coins.kind(value) == type ? [type, type == :eth ? value.downcase : value] : nil
      when :attack then return [type, value.upcase] if value.match?(/\A(?:AML\.)?TA?\d{4}(?:\.\d{3})?\z/i)
      when :cve, :weakness, :asn then value = value.upcase
      when :cidr then return (n = (IPAddr.new(value) rescue nil)) && [type, "#{n}/#{n.prefix}"]
      end
      hash = value.match?(/\A\h+\z/) && Kinds.group(type) == 'file' || %i[domain email mac ipv6 onion ja3 ja3s hassh hassh_server jarm].include?(type)
      value = value.downcase.tr('-', ':') if type == :mac
      value = value.downcase if hash
      Kinds.fits?(type, value) ? [type, value] : nil
    end

    # Every indicator in the text, deduplicated, in the order first seen.
    # hosts: also list each URL's host and each email's domain as domains (or IPs).
    def extract(text, hosts: false, ignore: [])
      clean = refang(text)
      # Whatever the author bothered to defang is a network indicator, never a file.
      defanged = text.dup.force_encoding(Encoding::UTF_8).scrub(' ').scan(/[\w-]+(?:\s*[\[({](?:\.|dot)[\])}]\s*[\w-]+|\.[\w-]+)+/i)
                     .select { |s| s.match?(/[\[({]/) }.to_set { |s| refang(s).downcase }
      hits = []
      seen = Set.new
      add = lambda do |type, value, at|
        key = [type, value]
        next if seen.include?(key)
        next if type == :domain && ignored?(value, ignore)

        seen << key
        hits << Hit.new(type, value, at)
      end
      masked = clean.dup
      mask = ->(m) { masked[m.begin(0)...m.end(0)] = ' ' * (m.end(0) - m.begin(0)) }

      each_match(clean, URL) do |m|
        url = trim_url(m[0])
        next if url.split('://', 2)[1].to_s.empty?

        # A webhook is a password with a web address: only whose it is gets kept.
        kept = Kinds.webhook(url)
        add.call(*(kept || [Kinds.repository?(url) ? :code_repository : :url, url]), m.begin(0))
        mask.call(m)
        next unless hosts

        host = url.split('://', 2)[1].split(%r{[/?#]}, 2)[0].sub(/:\d+\z/, '').sub(/\A[^@]*@/, '').downcase
        if host.match?(/\A#{IPV4}\z/) then add.call(:ipv4, host, m.begin(0))
        elsif host.match?(/\A#{ONION}\z/) && Coins.onion?(host) then add.call(:onion, host, m.begin(0))
        elsif domain?(host) then add.call(:domain, host, m.begin(0))
        end
      end
      # Message IDs look just like addresses, but nobody reads mail there.
      each_match(masked, INLINE[:email_message_id]) do |m|
        add.call(:email_message_id, m[0], m.begin(0))
        mask.call(m)
      end
      each_match(masked, EMAIL) do |m|
        email = m[0].downcase
        domain = email.split('@', 2)[1]
        next unless domain?(domain)

        add.call(:email, email, m.begin(0))
        mask.call(m)
        add.call(:domain, domain, m.begin(0)) if hosts
      end
      INLINE.each do |type, re|
        each_match(masked, re) do |m|
          add.call(type, m[0].sub(/[.)]+\z/, ''), m.begin(0))
          mask.call(m)
        end
      end
      masked.scan(/\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b/) do
        m = Regexp.last_match
        add.call(:iban, m[0].delete(' '), m.begin(0)) if Kinds::IBAN[m[0].delete(' ')]
      end
      each_match(masked, ONION) do |m|
        add.call(:onion, m[0].downcase, m.begin(0)) if Coins.onion?(m[0])
        mask.call(m)
      end
      each_match(masked, ETHTX) do |m|
        add.call(:ethtx, m[0].downcase, m.begin(0))
        mask.call(m)
      end
      each_match(masked, COIN) do |m|
        coin = Coins.kind(m[0]) or next
        add.call(coin, coin == :eth || m[0].match?(/\A(?:bc|ltc)1/i) ? m[0].downcase : m[0], m.begin(0))
        mask.call(m)
      end
      each_match(masked, MAC) do |m|
        add.call(:mac, m[0].downcase.tr('-', ':'), m.begin(0))
        mask.call(m)
      end
      each_match(masked, ASN) { |m| add.call(:asn, m[0], m.begin(0)) }
      [CIDR4, CIDR6].each do |re|
        each_match(masked, re) do |m|
          net = (IPAddr.new(m[0]) rescue next)
          add.call(:cidr, "#{net}/#{net.prefix}", m.begin(0))
          mask.call(m)
        end
      end
      each_match(masked, CVE) { |m| add.call(:cve, m[0].upcase, m.begin(0)) }
      each_match(masked, ATTACK) { |m| add.call(:attack, m[0], m.begin(0)) }
      each_match(masked, HEX) do |m|
        type = named_hash(clean[[m.begin(0) - 40, 0].max...m.begin(0)], m[0].length)
        next unless type
        next if m[0].match?(/\A(.)\1+\z/) # 000...0 isn't a hash anyone means

        add.call(type, m[0].downcase, m.begin(0))
        mask.call(m)
      end
      each_match(masked, IPV4) do |m|
        add.call(:ipv4, m[0], m.begin(0))
        mask.call(m)
      end
      each_match(masked, IPV6) do |m|
        v = m[0]
        next unless v.count(':') >= 2 && v.match?(/[0-9a-f]/i) && v.length >= 3

        begin
          ip = IPAddr.new(v)
          next unless ip.ipv6?
        rescue IPAddr::Error, ArgumentError
          next
        end
        add.call(:ipv6, v.downcase, m.begin(0))
        mask.call(m)
      end
      each_match(masked, DOMAIN) do |m|
        name = m[0].downcase.chomp('.')
        if !defanged.include?(name) && file_name?(m[0])
          add.call(:file, m[0], m.begin(0))
          mask.call(m)
        elsif domain?(name)
          add.call(:domain, name, m.begin(0))
          mask.call(m)
        end
      end
      each_match(masked, FILE) do |m|
        add.call(:file, m[0], m.begin(0)) if FILE_EXTS.include?(m[1].downcase)
      end
      hits.sort_by!(&:at)
      hits
    end

    # Length doesn't say which hash it is; the words right before it often do.
    HASH_WORDS = [[/ja3s\W*\z/i, 32, :ja3s], [/ja3\W*\z/i, 32, :ja3], [/hassh\s*server\W*\z/i, 32, :hassh_server], [/hassh\W*\z/i, 32, :hassh], [/imphash\W*\z/i, 32, :imphash],
                  [/rich[\s_-]*(?:header|pe)?[\s_-]*(?:hash)?\W*\z/i, 32, :rich_header_hash], [/symhash\W*\z/i, 32, :symhash], [/pehash\W*\z/i, 40, :pehash], [/cdhash\W*\z/i, 40, :cdhash],
                  [/(?:commit|git)(?:\s+hash)?\W*\z/i, 40, :git_commit], [/(?:pgp|gpg)(?:\s+(?:key|fingerprint))*\W*\z/i, 40, :pgp_fingerprint], [/authenti(?:code\s*)?hash\W*\z/i, 64, :authentihash],
                  [/gimphash\W*\z/i, 64, :gimphash], [/permhash\W*\z/i, 64, :permhash], [/sha3-256\W*\z/i, 64, :sha3_256], [/sha3-512\W*\z/i, 128, :sha3_512],
                  [/(?:cert(?:ificate)?|tls|x\.?509)[\s\w-]{0,20}(?:fingerprint|thumbprint|serial)?\W*\z/i, 40, :x509_fingerprint]].freeze

    def named_hash(before, length)
      HASH_WORDS.find { |re, len, _| len == length && before.match?(re) }&.last || { 32 => :md5, 40 => :sha1, 56 => :sha224, 62 => :jarm, 64 => :sha256, 96 => :sha384, 128 => :sha512 }[length]
    end

    # Kinds distinctive enough to pick out of running text.
    INLINE = {
      ja4: /(?<![\w])[tqd](?:1[0-3]|s[1-3]|d[1-3]|00)[di]\d{4}[a-z0-9]{2}_[a-f0-9]{12}_[a-f0-9]{12}(?!\w)/,
      ja4s: /(?<![\w])[tqd](?:1[0-3]|s[1-3]|d[1-3]|00)\d{2}[a-z0-9]{2}_[a-f0-9]{4}_[a-f0-9]{12}(?!\w)/,
      ja4h: /(?<![\w])[a-z]{2}\d{2}[cn][rn]\d{2}[a-z0-9]{4}(?:_[a-f0-9]{12}){3}(?!\w)/,
      ja4x: /(?<![\w])[a-f0-9]{12}_[a-f0-9]{12}_[a-f0-9]{12}(?!\w)/,
      community_id: %r{(?<![\w:])1:[A-Za-z0-9+/]{27}=},
      ssh_host_key: %r{\bSHA256:[A-Za-z0-9+/]{43}=?(?![\w+/])},
      tlsh: /\bT1\h{70}\b/,
      email_message_id: /(?:(?<=[Mm]essage-[Ii][Dd]: )|(?<=[Ii]n-[Rr]eply-[Tt]o: ))<[^<>\s@]+@[^<>\s]+>/,
      windows_sid: /\bS-1-5-21(?:-\d+){3,4}\b/,
      aws_access_key_id: /\b(?:AKIA|ASIA|AIDA|AROA)[A-Z0-9]{16}\b/,
      aws_arn: /\barn:aws[a-z-]*:[^:\s]*:[^:\s]*:[^:\s]*:[^\s"',;]+/,
      package: %r{\bpkg:[a-z][a-z0-9.+-]*/[^\s"',;)]+},
      web_tracker_id: /\b(?:UA-\d{4,10}-\d{1,4}|GTM-[A-Z0-9]{6,8}|G-[A-Z0-9]{10})\b/,
      weakness: /\bCWE-\d{1,5}\b/,
      usb_device: /\bVID_\h{4}&PID_\h{4}(?:[&\\][\w&.-]*\w)?\b/,
      registry_key: /\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HK(?:LM|CU|CR))\\[^\s"'<>|,;]+(?: [A-Z][^\s"'<>|,;]*\\[^\s"'<>|,;]+)*/,
      named_pipe: /\\\\\.\\pipe\\[^\s"'<>|,;]+/i,
      mutex: /\bGlobal\\[^\s"'<>|,;]+/,
      pdb_path: /\b[A-Z]:\\[^"'<>|\n]{1,200}?\.pdb\b/i
    }.freeze

    def group(hits)
      TYPES.to_h { |t| [t, hits.select { |h| h.type == t }.map(&:value)] }.reject { |_, v| v.empty? }
    end

    def domain?(name)
      labels = name.downcase.split('.')
      return false if labels.length < 2 || labels.any?(&:empty?)
      return false if labels.last.match?(/\A\d+\z/)
      return false if labels.all? { |l| l.match?(/\A\d+\z/) }

      TLDS.include?(labels.last)
    end

    # Whether a dotted name reads as a file (invoice.zip, run_me.sh) rather than a host.
    def file_name?(name)
      stem, _, ext = name.rpartition('.')
      ext = ext.downcase
      return false if name.downcase.start_with?('www.')
      return stem.match?(FILEISH) || stem.match?(/[A-Z_]/) if EITHER.include?(ext)

      FILE_EXTS.include?(ext)
    end

    def ignored?(domain, ignore)
      ignore.any? { |i| domain == i || domain.end_with?(".#{i}") }
    end

    # A URL runs to the first space, but not through the punctuation a sentence puts after it.
    def trim_url(url)
      u = url.sub(/[.,;:!?'"]+\z/, '')
      # A closing bracket that the URL never opened belongs to the sentence.
      { ')' => '(', ']' => '[' }.each do |close, open|
        u = u.chomp(close) while u.end_with?(close) && u.count(close) > u.count(open)
      end
      u.sub(/[.,;:!?'"]+\z/, '')
    end

    def each_match(text, re)
      pos = 0
      while (m = re.match(text, pos))
        yield m
        pos = m.end(0) > m.begin(0) ? m.end(0) : m.begin(0) + 1
      end
    end
  end
end
