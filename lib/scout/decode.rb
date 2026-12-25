# frozen_string_literal: true

require 'base64'
require 'digest'
require 'openssl'
require 'socket'
require 'stringio'
require 'zlib'

module Scout
  # What can be read out of an indicator without asking anybody: the account inside an AWS
  # key ID, the day a Discord account was made, what an encoded command really runs.
  module Decode
    # What the same length or shape could be instead, for when nobody said.
    COULD_BE = {
      md5: 'an imphash, a JA3 or a HASSH; say "imphash:..." or "ja3:..." if so', sha1: 'a Git commit, a certificate or a PGP key; say "git_commit:..." if so',
      sha256: 'a SHA3-256, an authentihash or a certificate; say "authentihash:..." if so', azure_tenant_id: 'an app ID, a tunnel, a device or a .NET GUID',
      android_package: 'an iOS app under the same name; say "ios_bundle_id:..." to check', telegram_account: 'an account anywhere else that uses @', bic: 'just a word in capitals', imsi: 'an IMEI with a typo'
    }.freeze
    EMPTY = { md5: 'MD5', sha1: 'SHA1', sha224: 'SHA224', sha256: 'SHA256', sha384: 'SHA384', sha512: 'SHA512', sha3_224: 'SHA3-224', sha3_256: 'SHA3-256', sha3_384: 'SHA3-384',
              sha3_512: 'SHA3-512', sha512_224: 'SHA512-224', sha512_256: 'SHA512-256' }.freeze
    PORTS = { 4444 => "Metasploit's default listener", 50_050 => "Cobalt Strike's team server", 31_337 => 'Back Orifice and a long line of jokes', 5985 => 'WinRM', 5986 => 'WinRM over TLS',
              3389 => 'Remote Desktop', 445 => 'SMB', 6667 => 'IRC', 9001 => 'Tor relays', 9050 => "Tor's local proxy", 4782 => "Quasar RAT's default", 7443 => "Mythic's web panel", 8888 => "Sliver's default multiplayer port is 31337; 8888 is often a proxy or Jupyter" }.freeze
    # Where things survive a reboot, and the technique each place belongs to.
    PERSIST = [
      [/\\Explorer\\RunMRU/i, "what was typed into the Run box, where ClickFix lures leave their trace", 'T1204.004'],
      [/\\CurrentVersion\\(?:Policies\\Explorer\\)?Run(?:Once(?:Ex)?|Services(?:Once)?)?(?:\\|\z)/i, 'starts at logon', 'T1547.001'], [/\\Winlogon(?:\\|\z)/i, 'runs as Windows logs someone on', 'T1547.004'],
      [/\\Image File Execution Options\\|\\SilentProcessExit/i, 'hijacks another program as it starts', 'T1546.012'], [/\\AppInit_DLLs|\\Windows\\LoadAppInit/i, 'loaded into every window', 'T1546.010'],
      [/\\AppCertDLLs/i, 'loaded into every new process', 'T1546.009'], [/\\Control\\Lsa(?:\\|\z)/i, 'loaded into LSASS, or changes how it guards secrets', 'T1547.005'],
      [/\\Control\\SecurityProviders\\WDigest/i, 'keeps passwords in memory in the clear', 'T1003.001'], [/\\Services\\/i, 'a service or driver', 'T1543.003'],
      [/\\InprocServer32|\\LocalServer32|\\TreatAs/i, 'hijacks a COM object', 'T1546.015'], [/\\Active Setup\\/i, 'runs once for each user', 'T1547.014'], [/\\Print\\Monitors/i, 'loaded by the print spooler', 'T1547.010'],
      [/\\UserInitMprLogonScript/i, 'a logon script', 'T1037.001'], [/\\Windows Defender\\(?:Exclusions|Real-Time)/i, 'tells Defender to look away', 'T1562.001'], [/\\Terminal Server(?:\\|\z)/i, 'turns Remote Desktop on or changes it', 'T1021.001'],
      [%r{/\.(?:bashrc|bash_profile|profile|zshrc|zprofile)\z|/etc/profile}, 'runs with every shell', 'T1546.004'], [%r{/ld\.so\.preload}, 'loaded into every program', 'T1574.006'], [%r{/authorized_keys}, 'lets a key log in', 'T1098.004'],
      [%r{/etc/cron|/var/spool/cron}, 'runs on a schedule', 'T1053.003'], [%r{/systemd/}, 'a systemd unit', 'T1543.002'], [%r{/LaunchAgents/}, 'starts when someone logs in to the Mac', 'T1543.001'],
      [%r{/LaunchDaemons/}, 'starts with the Mac', 'T1543.004'], [%r{/rc\.local}, 'runs at boot', 'T1037.004'], [%r{/pam\.d/|pam_\w+\.so}, 'sits in the login itself', 'T1556.003'], [/\\Start Menu\\Programs\\Startup/i, 'starts at logon', 'T1547.001'],
      [/\\System32\\Tasks\\/i, 'a scheduled task', 'T1053.005']
    ].freeze
    SIDS = { 'S-1-0-0' => 'Nobody', 'S-1-1-0' => 'Everyone', 'S-1-5-7' => 'Anonymous', 'S-1-5-18' => 'SYSTEM', 'S-1-5-19' => 'LOCAL SERVICE', 'S-1-5-20' => 'NETWORK SERVICE', 'S-1-5-32-544' => 'the Administrators group',
             'S-1-5-32-545' => 'the Users group', 'S-1-5-32-551' => 'Backup Operators', 'S-1-5-32-555' => 'Remote Desktop Users', 'S-1-5-11' => 'Authenticated Users' }.freeze
    RIDS = { 500 => 'the built-in Administrator', 501 => 'Guest', 502 => 'krbtgt, whose hash makes golden tickets', 512 => 'Domain Admins', 513 => 'Domain Users', 515 => 'Domain Computers', 516 => 'Domain Controllers', 518 => 'Schema Admins', 519 => 'Enterprise Admins' }.freeze
    AWS = { 'AKIA' => 'a long-lived access key', 'ASIA' => 'a temporary key', 'AIDA' => 'an IAM user', 'AROA' => 'a role', 'AGPA' => 'a group', 'AIPA' => 'an instance profile', 'ANPA' => 'a managed policy', 'APKA' => 'a public key', 'ACCA' => 'a context-specific credential' }.freeze
    EVENTS = { 1102 => 'the security log was cleared', 4104 => 'a PowerShell script block', 4624 => 'a logon', 4625 => 'a failed logon', 4648 => 'a logon with explicit credentials', 4672 => 'a logon with admin rights', 4688 => 'a process started',
               4697 => 'a service was installed', 4698 => 'a scheduled task was made', 4720 => 'an account was made', 4728 => 'someone was added to a global group', 4732 => 'someone was added to a local group', 4740 => 'an account was locked out',
               4768 => 'a Kerberos ticket was asked for', 4769 => 'a Kerberos service ticket was asked for', 4771 => 'Kerberos said no', 4776 => 'an NTLM check', 5140 => 'a share was opened', 7045 => 'a service was installed' }.freeze
    FED = %w[Boston New\ York Philadelphia Cleveland Richmond Atlanta Chicago St.\ Louis Minneapolis Kansas\ City Dallas San\ Francisco].freeze

    module_function

    def read(q)
      whole = EMPTY[q.type] && Digest_of_nothing(q.type)
      q.fact('careful', "that's the hash of an empty file, so it matches millions of them", tone: :warn) if whole == q.value
      send(q.type, q) if respond_to?(q.type)
      guid(q) if q.value.match?(/\A\{?\h{8}(?:-\h{4}){3}-\h{12}\}?\z/)
      places(q) if %i[registry_key registry_value file_path directory persistence_location].include?(q.type)
      q.fact('could also be', COULD_BE[q.type]) if COULD_BE[q.type]
    end

    def Digest_of_nothing(type) # rubocop:disable Naming/MethodName
      OpenSSL::Digest.new(EMPTY[type]).hexdigest('')
    rescue OpenSSL::Digest::DigestError, RuntimeError
      nil
    end

    def places(q)
      _, what, id = PERSIST.find { |re, _, _| q.value.match?(re) }
      return unless what

      q.fact('this spot', what, tone: :warn)
      q.link(:attack, id, 'the technique', tie: 0)
    end

    # ---- commands ----

    # What a command turns into once its encoding is peeled off, layer by layer.
    def layers(text, depth = 3)
      out = []
      while depth.positive?
        inner = peel(text) or break
        out << inner
        text = inner
        depth -= 1
      end
      out
    end

    def peel(text)
      blob = text[/(?:\s|\A)[-\/]e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?\s+["']?([A-Za-z0-9+\/=]{8,})/i, 1]
      wide = !blob.nil?
      blob ||= text[/FromBase64String\(\s*\\?["']([A-Za-z0-9+\/=\s]{12,})/i, 1]
      blob ||= text[/(?:echo|printf|<<<)\s+(?:-n\s+)?["']?([A-Za-z0-9+\/=]{12,})["']?\s*\|\s*(?:openssl\s+)?base64/i, 1]
      blob ||= text[/atob\(\s*["']([A-Za-z0-9+\/=]{12,})/, 1]
      return unless blob

      raw = Base64.decode64(blob)
      raw = unzip(raw) || raw
      s = if wide || raw.byteslice(0, 40).to_s.bytes.each_slice(2).count { |_, b| b&.zero? } > 8 then raw.byteslice(0, raw.bytesize / 2 * 2).force_encoding(Encoding::UTF_16LE).encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?')
          else raw.force_encoding(Encoding::UTF_8).scrub('?')
          end
      # Commands are nearly all plain letters, whatever language wrote them.
      s if s.count("\t\r\n -~") > s.length * 0.7 && s.count('?') < s.length / 3
    end

    # Compressed payloads, but never more than a megabyte of one.
    def unzip(raw)
      return unless raw.start_with?("\x1f\x8b".b)

      Zlib::GzipReader.new(StringIO.new(raw)).read(1_048_576)
    rescue Zlib::Error
      nil
    end

    SIGNS = [[/-w(?:in(?:dowstyle)?)?\s+h(?:id)?/i, 'hides its window'], [/-(?:ep|ex(?:ec(?:utionpolicy)?)?)\s+(?:bypass|unrestricted)|-nop\b/i, 'skips the script rules'],
             [/DownloadString|DownloadFile|Invoke-WebRequest|\biwr\b|\bcurl\b|\bwget\b|Net\.WebClient|Start-BitsTransfer|certutil.*-urlcache/i, 'downloads something'], [/\bIEX\b|Invoke-Expression|\|\s*(?:sh|bash|iex)\b/i, 'runs what it gets'],
             [/Add-MpPreference|Set-MpPreference|DisableRealtime/i, 'turns off Defender'], [/verify you are human|cloudflare|captcha|i am not a robot|ray id/i, 'pretends to be a human check'], [/vssadmin.*delete|shadowcopy.*delete|wbadmin.*delete/i, 'deletes backups']].freeze

    def command_line(q)
      inside = layers(q.value)
      inside.each_with_index { |t, i| q.fact(i.zero? ? 'decodes to' : 'and that to', t[0, 1200], tone: :bad) }
      all = [q.value, *inside]
      signs = SIGNS.select { |re, _| all.any? { |t| t.match?(re) } }.map(&:last)
      q.fact('does', signs.join(', '), tone: :warn) if signs.any?
      all.flat_map { |t| t.scan(/\b([a-z0-9_-]+\.exe)\b|(?:\A|[\s|;&"'\\])(powershell|mshta|rundll32|regsvr32|certutil|bitsadmin|wscript|cscript|msiexec|wmic|forfiles)(?=\s|\z)/i) }
         .flatten.compact.map { |f| f.downcase.end_with?('.exe') ? f.downcase : "#{f.downcase}.exe" }.uniq.each { |f| q.link(:file, f, 'runs', tie: 0) }
      nested(q, inside)
    end
    alias clickfix_command command_line
    alias process_tree command_line
    alias cron_job command_line
    alias process command_line
    module_function :clickfix_command, :process_tree, :cron_job, :process

    # Indicators inside something longer lead somewhere on their own.
    def nested(q, more = [])
      [q.value, *more].flat_map { |t| IOC.extract(t) }.uniq { |h| [h.type, h.value] }.each do |h|
        q.link(h.type, h.value, 'inside it', tie: 4) unless h.value == q.value || (h.type == :file && q.type != :email_attachment)
      end
    end

    # ---- the network ----

    def port(q)
      n = q.value.to_i
      known(q, n, q.value[%r{/(\w+)}, 1] || 'tcp')
    end

    def known(q, num, proto = 'tcp')
      name = begin
        Socket.getservbyport(num, proto == 'udp' ? 'udp' : 'tcp')
      rescue SocketError
        nil
      end
      q.fact('port', [name && "#{num} is usually #{name}", PORTS[num]].compact.join('; '), tone: PORTS[num] ? :warn : nil) if name || PORTS[num]
    end

    def ip_port(q)
      ip, _, num = q.value.rpartition(':')
      ip = ip.delete('[]')
      known(q, num.to_i)
      q.link(ip.include?(':') ? :ipv6 : :ipv4, ip, 'the address', tie: 5)
    end

    def host_port(q)
      known(q, q.value[/\d+\z/].to_i)
      q.link(:domain, q.value.downcase[/\A[^:]+/], 'the host', tie: 5)
    end

    def http_header(q)
      name, value = q.value.split(':', 2)
      q.fact('header', name, tie: 2)
      q.fact('value', value.to_s.strip, tie: 3)
      nested(q)
    end
    alias email_header http_header
    module_function :email_header

    # RIDs under a domain SID are people and groups; the part before is the domain itself.
    def windows_sid(q)
      return q.fact('that is', SIDS[q.value]) if SIDS[q.value]

      parts = q.value.split('-')
      return unless q.value.start_with?('S-1-5-21-') && parts.size == 8

      rid = parts.last.to_i
      q.fact('that is', RIDS[rid] || (rid >= 1000 ? 'an account or group somebody made' : 'a built-in account or group'))
      q.fact('domain or machine', parts[0..-2].join('-'), tie: 5)
    end

    def log_event(q)
      n = q.value[/\d+\z/].to_i
      q.fact('records', EVENTS[n]) if EVENTS[n]
    end

    def onion(q)
      name = q.value.delete_suffix('.onion').split('.').last.to_s
      if name.length == 16 then q.fact('version', "an old v2 address; those stopped working in 2021", tone: :warn)
      elsif !Coins.onion?(q.value) then q.fact('careful', "its checksum doesn't add up, so there's a typo in it", tone: :warn)
      end
    end

    # ---- the cloud ----

    # The account number is packed into every key ID, no permission needed.
    def aws_access_key_id(q)
      q.fact('kind', AWS[q.value[0, 4]])
      bits = q.value[4, 10].to_s.each_char.map { |c| 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.index(c) or return }.inject(0) { |a, n| (a << 5) | n }
      account = format('%012d', ((bits >> 2) & 0x7fffffffff80) >> 7)
      q.fact('AWS account', account, tie: 5)
      q.link(:aws_account_id, account, 'belongs to account', tie: 5)
    end

    def aws_arn(q)
      _, part, service, region, account, what = q.value.split(':', 6)
      q.fact('service', service)
      q.fact('region', region)
      q.fact('resource', what)
      q.fact('cloud', { 'aws-cn' => 'AWS China', 'aws-us-gov' => 'AWS GovCloud' }[part])
      q.link(:aws_account_id, account, 'in account', tie: 5) if account.to_s.match?(/\A\d{12}\z/)
    end

    def gcp_service_account(q)
      project = q.value[/@([a-z0-9-]+)\.iam\.gserviceaccount/, 1]
      q.link(:gcp_project, project, 'in project', tie: 5) if project
    end

    # Version 1 GUIDs carry the time and the network card of whoever made them.
    def guid(q)
      g = q.value.delete('{}').downcase
      return unless g[14] == '1' && g.match?(/\A[\h-]+\z/)

      ticks = (g[15, 3] + g[9, 4] + g[0, 8]).hex
      at = Time.at((ticks - 0x01b21dd213814000) / 10_000_000.0)
      return unless at.year.between?(1995, Time.now.year + 1)

      q.fact('made on', q.day(at))
      mac = g[-12..].scan(/../).join(':')
      q.link(:mac, mac, 'made on a machine with this network card', tie: 5) if (mac[0, 2].hex & 1).zero?
    end

    # ---- mail ----

    def email_message_id(q)
      host = q.value[/@([^>\s]+)/, 1].to_s.downcase
      q.link(:domain, host, 'sent through', tie: 3) if IOC.domain?(host)
    end

    # Outlook writes the time into the first six bytes, whatever the Date header claims.
    def email_thread_index(q)
      raw = Base64.decode64(q.value)
      return if raw.bytesize < 22

      # Newer Outlooks put a 1 in front of the time, older ones start right with it.
      ticks = raw.start_with?("\x01\x01".b) ? raw.byteslice(1, 5).unpack1('H*').hex << 24 : raw.byteslice(0, 6).unpack1('H*').hex << 16
      at = Time.at(ticks / 10_000_000.0 - 11_644_473_600)
      q.fact('thread started', at.strftime('%Y-%m-%d %H:%M %Z'), tie: 1) if at.year.between?(1995, Time.now.year + 1)
      q.fact('thread', raw.byteslice(6, 16).unpack1('H*'), tie: 5)
      q.fact('replies since', ((raw.bytesize - 22) / 5).to_s) if raw.bytesize > 22
    end

    # ---- people ----

    def discord_id(q)
      q.fact('made on', q.day(Time.at(((q.value.to_i >> 22) + 1_420_070_400_000) / 1000.0)))
    end

    def saas_webhook(q)
      id = q.value[%r{webhooks/(\d+)}, 1] or return
      q.fact('made on', q.day(Time.at(((id.to_i >> 22) + 1_420_070_400_000) / 1000.0)))
      q.fact('careful', 'the secret half was dropped: whoever holds a webhook can use it', tone: :warn)
    end

    def social_account(q)
      n = q.value.delete('@')
      q.fact('made on, if it is from X', q.day(Time.at(((n.to_i >> 22) + 1_288_834_974_657) / 1000.0))) if n.match?(/\A\d{17,20}\z/)
    end

    def tox_id(q)
      ok = Kinds::TOX[q.value]
      q.fact(ok ? 'checksum' : 'careful', ok ? 'right' : "its checksum doesn't add up, so there's a typo in it", tone: ok ? nil : :warn)
      # The rest changes whenever the owner likes; this part is them.
      q.fact('public key', q.value[0, 64].downcase, tie: 5)
    end

    def matrix_id(q) = q.link(:domain, q.value.split(':', 2).last.downcase, 'on this server', tie: 2)
    def jabber_id(q) = q.link(:domain, q.value.split('@').last.split('/').first.downcase, 'on this server', tie: 2)

    # ---- phones ----

    def phone_number(q)
      name, = q.lists.country_of_number(q.value.delete('+'))
      q.fact('country', name)
      q.fact('careful', 'caller ID is easy to fake, so this may be somebody else entirely', tone: :warn)
    end
    alias premium_number phone_number
    module_function :premium_number

    def imei(q)
      q.fact('checksum', Kinds::LUHN[q.value] ? 'right' : 'wrong, so not a real one', tone: Kinds::LUHN[q.value] ? nil : :warn) if q.value.length == 15
      q.fact('model code (TAC)', q.value[0, 8], tie: 1)
    end

    def imsi(q)
      net = q.lists.mobile_network(q.value) or return
      q.fact('country', net['countryName'])
      q.fact('network', [net['brand'], net['operator']].compact.uniq.join(', '), tie: 0.5)
    end

    def iccid(q)
      name, = q.lists.country_of_number(q.value[2..])
      q.fact('country', name)
    end

    # ---- money ----

    def iban(q)
      q.fact('checksum', Kinds::IBAN[q.value] ? 'right' : "wrong, so there's a typo in it", tone: Kinds::IBAN[q.value] ? nil : :warn)
      q.fact('country', q.lists.country(q.value[0, 2]))
      q.fact('bank code', q.value[4, 4], tie: 0.5)
    end

    def bic(q)
      q.fact('country', q.lists.country(q.value[4, 2]))
      q.fact('bank code', q.value[0, 4], tie: 1)
      q.fact('branch', q.value[8, 3]) if q.value.length == 11 && !q.value.end_with?('XXX')
    end

    def aba_routing_number(q)
      q.fact('checksum', Kinds::ABA[q.value] ? 'right' : 'wrong, so not a real one', tone: Kinds::ABA[q.value] ? nil : :warn)
      d = q.value[0, 2].to_i
      d -= 20 if d.between?(21, 32)
      q.fact('Federal Reserve district', FED[d - 1]) if d.between?(1, 12)
    end

    def card_bin(q)
      n = q.value.to_i.digits.reverse.first(6).join.to_i
      brand = case n
              when 400_000..499_999 then 'Visa' when 510_000..559_999, 222_100..272_099 then 'Mastercard' when 340_000..349_999, 370_000..379_999 then 'American Express'
              when 352_800..358_999 then 'JCB' when 601_100..601_199, 644_000..659_999 then 'Discover' when 300_000..305_999, 360_000..369_999, 380_000..399_999 then 'Diners Club' when 620_000..629_999 then 'UnionPay'
              end
      q.fact('card network', brand)
    end

    def usb_device(q)
      maker, product = q.lists.usb(q.value[4, 4], q.value[13, 4])
      q.fact('made by', maker)
      q.fact('product', product)
      q.fact('serial', q.value[/[&\\](?!PID)(.+)\z/, 1].to_s.sub(/\APID_\h{4}[&\\]?/, ''), tie: 5)
    end
  end
end
