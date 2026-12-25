# frozen_string_literal: true

require 'json'
require 'set'
require_relative 'coins'
require_relative 'tlds'

module Scout
  # Every kind of indicator there is: the ones scout grew up with, and the rest of the 211 in
  # schema/ioc.schema.json (share/kinds.json is that schema's list). Any of them can be asked
  # for outright as "mutex:Global\foo"; the ones with a shape of their own are recognized.
  module Kinds
    ROWS = JSON.parse(File.read(File.expand_path('../../share/kinds.json', __dir__))).freeze
    # The schema's name for what scout calls something shorter.
    NATIVE = { 'onion_address' => :onion, 'mac_address' => :mac, 'email_address' => :email, 'file_name' => :file, 'vulnerability' => :cve, 'attack_technique' => :attack }.freeze
    SCHEMA = NATIVE.invert.merge(%i[btc ltc doge eth trx xmr sol].to_h { |c| [c, 'crypto_wallet'] }).merge(ethtx: 'crypto_transaction').freeze
    BY_NAME = ROWS.to_h { |r| [r['name'], r] }.freeze
    # Never sent to anybody and never searched for: things that are somebody's, or a secret.
    PRIVATE = %i[session_or_token_id bank_account card_bin payment_account phone_number premium_number imei imsi iccid persona user_principal_name sign_in_event
                 device_id aws_access_key_id saas_webhook prompt_injection physical_item].to_set.freeze

    UPPER = %w[asn url uri mac md5 ja3 ja3s ja4 ja4s ja4h ja4x ja4t ja4ssh jarm hassh tlsh ssh dns http html dom pdb unc elf wmi com api usb dkim mime aws arn gcp oauth ai mcp
               ci ide ios mdm sms imei imsi iccid pgp iban bic aba bin ics cpe rmm saas sid guid id ssid eui64 vhash].freeze
    LABELS = {
      'x509_fingerprint' => 'certificate fingerprint', 'x509_serial' => 'certificate serial', 'x509_subject' => 'certificate subject', 'ip_port' => 'IP and port',
      'host_port' => 'host and port', 'dotnet_guid' => '.NET GUID', 'user_principal_name' => 'sign-in name (UPN)', 'clickfix_command' => 'ClickFix command',
      'ios_bundle_id' => 'iOS bundle ID', 'azure_tenant_id' => 'Microsoft tenant ID', 'azure_application_id' => 'Microsoft app ID', 'saas_webhook' => 'SaaS webhook', 'saas_artifact' => 'SaaS artifact', 'other' => 'something else'
    }.freeze

    module_function

    def label(name)
      LABELS[name] || (name.match?(/\Asha/) ? name.sub(/\Asha3_/, 'SHA3-').sub(/\Asha(\d+)_?/) { "SHA-#{Regexp.last_match(1)}#{'/' if name.include?('_')}" } : name.split('_').map { |w| UPPER.include?(w) ? w.upcase : w }.join(' '))
    end

    def row(type) = BY_NAME[SCHEMA[type] || type.to_s]
    def what(type) = row(type)&.fetch('what')
    def group(type) = row(type)&.fetch('group')

    # Whether a value has the shape its kind calls for. Kinds without one take anything.
    def fits?(type, value)
      re = (@patterns ||= {})[type] ||= compile(row(type)&.dig('pattern'))
      value.match?(re)
    end

    def compile(src)
      return /\S/ unless src

      Regexp.new("\\A(?:#{src.delete_suffix('$(?!\n)').sub(/\$\(\?!\\n\)\z/, '').delete_prefix('^')})\\z")
    end

    # ---- told apart by shape ----

    LUHN = ->(s) { s.reverse.each_char.with_index.sum { |c, i| i.even? ? c.to_i : (c.to_i * 2).digits.sum } % 10 == 0 }
    IBAN = ->(s) { s.match?(/\A[A-Z]{2}\d{2}[A-Z0-9]{11,30}\z/) && (s[4..] + s[0, 4]).gsub(/[A-Z]/) { |c| (c.ord - 55).to_s }.to_i % 97 == 1 }
    TOX = ->(s) { s.match?(/\A\h{76}\z/) && [s].pack('H*').bytes.each_slice(2).inject([0, 0]) { |a, b| [a[0] ^ b[0], a[1] ^ b[1]] } == [0, 0] }
    ABA = ->(s) { s.match?(/\A\d{9}\z/) && s.each_char.with_index.sum { |c, i| c.to_i * [3, 7, 1][i % 3] } % 10 == 0 && s.to_i.positive? }
    PROGRAMS = 'powershell|pwsh|cmd|mshta|rundll32|regsvr32|certutil|bitsadmin|wscript|cscript|msiexec|schtasks|wmic|forfiles|conhost|osascript|nslookup|finger|curl|wget|bash|sh|zsh|python3?|reg|net|sc|explorer|ssh'
    ALT_ROOTS = %w[eth crypto nft wallet bit polygon dao blockchain bitcoin 888 zil lib i2p emc coin bazar hns].freeze
    PATHS = %r{\A(?:[A-Za-z]:\\|%\w+%\\|~/|/(?:bin|sbin|etc|usr|var|tmp|home|opt|root|dev|proc|run|mnt|srv|lib|boot|Users|Library|Applications|private|System|Volumes)/)}

    # Shapes that mean one thing, looked at before anything else and in this order.
    FIRST = [
      [:email_message_id, /\A<[^<>\s@]+@[^<>\s]+>\z/],
      [:gcp_service_account, /\A[^\s@]+@[a-z0-9.-]+\.gserviceaccount\.com\z/],
      [:ip_port, ->(s) { s.match?(/\A(?:[\d.]+|\[[0-9a-f:.]+\]):\d+\z/i) && fits?(:ip_port, s) }],
      [:host_port, ->(s) { fits?(:host_port, s) && TLDS.include?(s[/\.([a-z0-9-]+):\d+\z/i, 1].to_s.downcase) }],
      [:community_id, %r{\A1:[A-Za-z0-9+/]{27}=\z}],
      *%i[ja4 ja4s ja4h ja4x ja4ssh ssh_host_key windows_sid usb_device aws_access_key_id aws_arn package cpe weakness systemd_unit eui64 sdhash].map { |t| [t, ->(s) { fits?(t, s) }] },
      [:ja4t, /\A\d{2,6}_[0-9-]+_\d{1,5}_\d{1,3}(?:_[0-9R-]+)?\z/],
      [:ssh_public_key, %r{\A(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-\S+|sk-\S+) [A-Za-z0-9+/=]{20,}}],
      [:named_pipe, /\A\\\\[^\\]+\\pipe\\\S/i],
      [:unc_path, /\A\\\\[^\\\s]+\\\S/],
      [:registry_key, /\A(?:HKEY_[A-Z_]+|HK(?:LM|CU|CR|U|CC))\\/i],
      [:mutex, /\A(?:Global|Local)\\\S/],
      [:tlsh, /\AT1\h{70}\z/i],
      [:pdb_path, /[\\\/].*\.pdb\z/i],
      [:dkim, /\A\S+\._domainkey\.\S+\z/i],
      [:dns_record, /\Av=(?:spf1|DMARC1|DKIM1)\b/i],
      [:user_agent, %r{\A(?:Mozilla|Opera|curl|Wget|python-requests|Go-http-client|okhttp|axios)/\d\S*}],
      [:storage_bucket, %r{\A(?:s3|gs|az|wasbs?|abfss?)://\S+\z}],
      [:process_tree, /\A\S+\.exe(?: > \S+)+\z/i],
      [:cron_job, %r{\A(?:@(?:reboot|hourly|daily|weekly|monthly|yearly)|(?:[\d*/,-]+\s+){5})\S}],
      [:command_line, ->(s) { s.match?(/\A"?(?:\S*[\\\/])?(?:#{PROGRAMS})(?:\.exe)?"?\s+\S/i) && s.match?(%r{[-/\\.|"']}) }],
      [:service_banner, /\ASSH-\d\.\d+-\S/],
      [:x509_subject, /\A(?:CN|OU?|C|L|ST|SN|DC|E|emailAddress)=[^=]+/],
      [:com_object, /\A\{\h{8}(?:-\h{4}){3}-\h{12}\}\z/],
      [:container_image, %r{\A(?:docker\.io|ghcr\.io|quay\.io|gcr\.io|mcr\.microsoft\.com|public\.ecr\.aws|registry\.[\w.-]+)/[\w./-]+(?:[:@][\w.:-]+)?\z}],
      [:web_tracker_id, /\A(?:UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{8,12}|GTM-[A-Z0-9]{4,9}|AW-\d{8,12}|(?:ca-)?pub-\d{10,20})\z/],
      [:ssdeep, %r{\A\d{1,8}:[A-Za-z0-9/+]{6,}:[A-Za-z0-9/+]{3,}\z}],
      [:log_event, %r{\AMicrosoft-Windows-[\w-]+/\d+\z}],
      [:launchd_item, /\A[\w-]+(?:\.[\w-]+){2,}\.plist\z/],
      [:kernel_module, /\A[\w-]+\.ko\z/],
      [:uri, /\A(?:ms-[\w-]+|search-ms|data|mailto|file|javascript|vbscript|magnet|tg|intent):/i],
      [:directory, ->(s) { s.match?(PATHS) && s.match?(%r{[\\/]\z}) }],
      [:file_path, PATHS],
      [:http_header, /\A[A-Z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+: \S/],
      [:matrix_id, /\A[@#!][^\s:@]+:[a-z0-9.-]+\.[a-z]{2,}\z/i],
      [:byte_pattern, /\A(?:\h{2}|\?\?|\[\d*-?\d*\])(?:\s+(?:\h{2}|\?\?|\[\d*-?\d*\])){3,}\z/]
    ].freeze

    # Shapes tried when nothing better fits.
    LAST = [
      [:http_method, /\A(?:PROPFIND|PROPPATCH|MKCOL|TRACE|TRACK|CONNECT|DEBUG|BITS_POST|RPC_IN_DATA|RPC_OUT_DATA)\z/], [:iban, IBAN], [:tox_id, /\A\h{76}\z/], [:jarm, /\A\h{62}\z/], [:sha224, /\A\h{56}\z/], [:sha384, /\A\h{96}\z/], [:session_messenger_id, /\A05\h{64}\z/],
      [:chromium_extension_id, /\A[a-p]{32}\z/], [:phone_number, /\A\+[1-9]\d{6,14}\z/], [:iccid, ->(s) { s.match?(/\A89\d{16,20}\z/) }],
      [:discord_id, /\A\d{17,20}\z/], [:imei, ->(s) { s.match?(/\A\d{15}\z/) && LUHN[s] }], [:imsi, /\A[2-7]\d{14}\z|\A001\d{12}\z/], [:aws_account_id, /\A\d{12}\z/],
      [:aba_routing_number, ABA], [:port, %r{\A\d{1,5}/(?:tcp|udp|sctp)\z}], [:favicon_hash, /\A-\d{6,10}\z/],
      [:azure_tenant_id, /\A\h{8}(?:-\h{4}){3}-\h{12}\z/], [:volume_serial, /\A(?=.*[A-F])[0-9A-F]{4}-[0-9A-F]{4}\z/],
      [:blockchain_domain, ->(s) { s.match?(/\A[^\s.\/]+(?:\.[^\s.\/]+)+\z/) && ALT_ROOTS.include?(s.split('.').last.downcase) }],
      [:url_path, %r{\A/\S+\z}], [:ci_workflow, %r{\A[\w.-]+/[\w.-]+@[\w.-]+\z}], [:container_image, %r{\A[a-z0-9][a-z0-9_.-]*/[a-z0-9_.-]+:[\w.-]+\z}],
      [:kubernetes_resource, %r{\A[a-z0-9-]+/(?:pod|deployment|daemonset|statefulset|job|cronjob|service|secret|configmap|serviceaccount|role|clusterrole|rolebinding)s?/[\w.-]+\z}i],
      [:cloud_resource, /\A(?:i|vol|snap|ami|sg|vpc|subnet|eni|eipalloc)-\h{8,17}\z/], [:cloud_api_call, /\A[a-z0-9-]+:[A-Z][A-Za-z]+\z/],
      [:ransomware_extension, /\A\.[A-Za-z0-9_-]{2,20}\z/], [:android_package, /\A(?:com|org|net|io|me|app|dev|co|de|uk|fr|it|es|ru|cn|jp|kr|br|in)(?:\.[A-Za-z]\w*)+\z/], [:telegram_account, /\A@[A-Za-z]\w{4,31}\z/],
      [:bic, ->(s) { s.match?(/\A[A-Z]{4}(?:AD|AE|AT|AU|BE|BG|BR|CA|CH|CN|CY|CZ|DE|DK|EE|ES|FI|FR|GB|GR|HK|HR|HU|IE|IL|IN|IS|IT|JP|KR|LT|LU|LV|MT|MX|NG|NL|NO|NZ|PK|PL|PT|RO|RS|RU|SA|SE|SG|SI|SK|TH|TR|UA|US|VN|ZA)[A-Z0-9]{2}(?:[A-Z0-9]{3})?\z/) }]
    ].freeze

    def by_shape(list, str)
      list.find { |_, test| test.is_a?(Regexp) ? str.match?(test) : instance_exec(str, &test) }&.first
    end

    # Webhook and bot addresses are passwords: whoever holds one can use it. Only the part
    # that says whose it is gets kept, and it never goes anywhere.
    def webhook(url)
      case url
      when %r{\Ahttps?://(?:\w+\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/(\d+)/}i then [:saas_webhook, "https://discord.com/api/webhooks/#{Regexp.last_match(1)}/redacted"]
      when %r{\Ahttps?://hooks\.slack\.com/(?:services|workflows)/(T\w+)/}i then [:saas_webhook, "https://hooks.slack.com/services/#{Regexp.last_match(1)}/redacted"]
      when %r{\Ahttps?://api\.telegram\.org/bot(\d+):}i then [:telegram_account, Regexp.last_match(1)]
      when %r{\A(https?://[\w.-]+\.webhook\.office\.com)/}i then [:saas_webhook, "#{Regexp.last_match(1)}/redacted"]
      end
    end

    # A repository's own page, not something inside it.
    def repository?(url) = url.match?(%r{\Ahttps?://(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/[\w.-]+/[\w.-]+?(?:\.git)?/?\z}i)
  end
end
