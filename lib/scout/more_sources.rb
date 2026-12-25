# frozen_string_literal: true

require_relative 'sources'
require_relative 'decode'

module Scout
  # The rest of the places to look: packages, code, apps, containers, tenants, tools.
  module Sources
    module_function

    # Everything that can be worked out from the thing itself.
    def itself(q)
      basics(q)
      Decode.read(q)
      # Longer things often have indicators inside them.
      Decode.nested(q) if q.value.length > 12 && Kinds.row(q.type) && !SELF_CONTAINED.include?(q.type)
      by_hand(q)
    end

    # Kinds whose value is one thing, so looking inside would only find itself again.
    SELF_CONTAINED = (%i[domain onion ipv4 ipv6 cidr asn email mac url file md5 sha1 sha256 sha512 cve attack name ip_port host_port command_line clickfix_command process_tree cron_job process
                         http_header email_header package code_repository email_message_id aws_arn gcp_service_account container_image ide_extension_id android_package ios_bundle_id
                         saas_webhook blockchain_domain firefox_extension_id launchd_item systemd_unit matrix_id jabber_id user_principal_name] + IOC::COINS).to_set.freeze

    HANDS = {
      favicon_hash: ['Shodan', 'https://www.shodan.io/search?query=http.favicon.hash%%3A%s'], jarm: ['Shodan', 'https://www.shodan.io/search?query=ssl.jarm%%3A%s'],
      ja3s: ['Shodan', 'https://www.shodan.io/search?query=ssl.ja3s%%3A%s'], hassh: ['Shodan', 'https://www.shodan.io/search?query=ssh.hassh%%3A%s'], hassh_server: ['Shodan', 'https://www.shodan.io/search?query=ssh.hassh%%3A%s'],
      html_title: ['Shodan', 'https://www.shodan.io/search?query=http.title%%3A%%22%s%%22'], service_banner: ['Shodan', 'https://www.shodan.io/search?query=%%22%s%%22'], ssh_host_key: ['Shodan', 'https://www.shodan.io/search?query=%%22%s%%22'],
      x509_fingerprint: ['crt.sh', 'https://crt.sh/?q=%s'], x509_serial: ['crt.sh', 'https://crt.sh/?serial=%s'], x509_subject: ['Shodan', 'https://www.shodan.io/search?query=ssl%%3A%%22%s%%22'],
      web_tracker_id: ['PublicWWW', 'https://publicwww.com/websites/%%22%s%%22/']
    }.freeze
    # Strings out of code and off machines: the place they turn up is other people's code.
    CODE = %i[mutex named_pipe sync_object pdb_path file_string user_agent registry_key registry_value api_call windows_service driver kernel_module scheduled_task
              environment_variable com_object dotnet_guid url_path http_header cookie malware_config_value phishing_kit web_shell window_title systemd_unit].freeze

    # Where a person could search for it, for kinds with nobody to ask. Opened only by you.
    def by_hand(q)
      return if Kinds::PRIVATE.include?(q.type)

      name, url = HANDS[q.type] || (CODE.include?(q.type) ? ['GitHub', 'https://github.com/search?type=code&q=%%22%s%%22'] : nil)
      q.link(:url, format(url, q.esc(q.value)), 'search by hand', note: "on #{name}", common: true, tie: 0) if url
    end

    # ---- lists ----

    # Which ransomware uses that extension, or leaves a note with that name.
    def locked_files(q)
      want = q.value.downcase
      hits = q.lists.lockers.select { |l| (q.type == :ransomware_extension ? l[:extensions] : l[:notes]).include?(want) }
      # A name half of them use says it's ransomware, and nothing about whose.
      return q.fact('ransom note', "#{hits.size} families leave a note by that name, #{hits.first(5).map { |l| l[:name] }.join(', ')} among them", tone: :warn) if hits.size > 6

      hits.each do |l|
        q.lead(l[:name], :ransomware, q.type == :ransomware_extension ? 'adds that extension to what it locks' : 'leaves a note by that name', score: 2)
      end
      q.fact('careful', 'extensions get reused and faked, so look at the note too') if q.type == :ransomware_extension && q.found?
    end

    # Remote management tools, which are legal, signed, and half of how intrusions work now.
    def lolrmm(q)
      t = q.lists.rmm(q.type, q.value) or return
      q.fact('remote access tool', t['Name'], tone: :warn, tie: q.type == :rmm_tool ? 3 : 1)
      q.fact('about it', t['Description'])
      q.fact('found on disk as', (Lists.rmm_files(t) + (t.dig('Details', 'InstallationPaths') || [])).grep(/\S/).uniq.first(6).join(', '))
      Lists.rmm_domains(t).first(20).each { |d| q.link(:domain, d, 'where it connects', tie: 1) unless d == q.value }
    end

    def loldrivers(q)
      return if q.type == :file && !q.value.downcase.end_with?('.sys')

      d = q.lists.bad_driver(q.value) or return
      q.fact('vulnerable driver', "listed as #{d[:category]}, attackers bring it along to get into the kernel", tone: :bad)
      q.link(:attack, d[:technique], 'the technique', tie: 0) if d[:technique]
      d[:hashes].first(10).each { |h| q.link(:sha256, h, 'a known copy', tie: 3) }
    end

    # abuse.ch's certificates and TLS fingerprints of command servers.
    def sslbl(q)
      why = q.lists.sslbl(q.type == :ja3 ? :ja3 : :certs)[q.value.downcase.delete(':')] or return
      q.fact('on the SSL blacklist', why, tone: :bad)
      name = why[/\A(.+?)\s+(?:C2|C&C|malware)/i, 1]
      q.lead(name, :malware, "abuse.ch lists it as #{why}", link: 'https://sslbl.abuse.ch/', score: q.type == :ja3 ? 2 : 4) if name
      q.fact('careful', 'plenty of honest software shares a JA3 with malware') if q.type == :ja3
    end

    # ---- code and packages ----

    # Known bad versions first; the registries take malware down, so gone is an answer too.
    def osv(q)
      r = q.fetch.json('https://api.osv.dev/v1/query', ttl: 3600, json: { package: { purl: q.value.sub(/@[^@\/]+\z/, '').sub(/[?#].*/, '') } })
      vulns = r['vulns'] || []
      raise Fetch::Missing, 'nothing known' if vulns.empty?

      bad = vulns.select { |v| v['id'].to_s.start_with?('MAL-') }
      q.fact('malicious', "yes: #{bad.first['summary'] || bad.first['id']}", tone: :bad) if bad.any?
      q.fact('known problems', "#{vulns.size}: #{vulns.first(5).map { |v| v['id'] }.join(', ')}", tone: :warn)
      vulns.flat_map { |v| v['aliases'] || [] }.grep(/\ACVE-/).uniq.first(10).each { |c| q.link(:cve, c, 'has', tie: 0) }
      vulns.first(6).each { |v| q.link(:url, "https://osv.dev/vulnerability/#{v['id']}", 'written up here', common: true, tie: 0) }
    end

    def registry(q)
      kind, rest = q.value.delete_prefix('pkg:').split('/', 2)
      name, version = rest.to_s.sub(/[?#].*/, '').match(%r{\A((?:%40|@)?[^@]+)(?:@(.+))?\z})&.captures
      return unless name

      name = name.sub('%40', '@')
      case kind
      when 'npm' then npm(q, name, version)
      when 'pypi' then pypi(q, name)
      end
    rescue Fetch::Missing
      q.fact('in the registry', 'no. It was taken down, or never there', tone: :warn)
    end

    def npm(q, name, version)
      r = q.get("https://registry.npmjs.org/#{q.esc(name).sub('%40', '@')}", ttl: 3600)
      t = r['time'] || {}
      q.fact('first published', q.day(t['created']), tie: 1)
      q.fact('latest version', "#{r.dig('dist-tags', 'latest')}, #{q.day(t[r.dig('dist-tags', 'latest')])}")
      q.fact('that version', t[version] ? "published #{q.day(t[version])}" : "isn't there, so it was probably pulled", tone: t[version] ? nil : :warn) if version
      hooks = (r.dig('versions', version || r.dig('dist-tags', 'latest'), 'scripts') || {}).slice('preinstall', 'install', 'postinstall')
      hooks.each { |k, v| q.fact("runs on #{k}", v, tone: :warn) }
      return q.fact('security hold', 'npm replaced it, so it was malware', tone: :bad) if r['description'].to_s.match?(/security holding package/i)

      (r['maintainers'] || []).first(8).each { |m| q.link(:code_platform_account, "npm/#{m['name']}", 'maintained by', tie: 4) }
      repo_link(q, r.dig('repository', 'url'))
    end

    def pypi(q, name)
      r = q.get("https://pypi.org/pypi/#{q.esc(name)}/json", ttl: 3600)
      i = r['info'] || {}
      times = (r['releases'] || {}).values.flatten.filter_map { |f| f['upload_time'] }
      q.fact('first published', q.day(times.min), tie: 1)
      q.fact('latest version', "#{i['version']}, #{q.day(times.max)}")
      q.fact('author', [i['author'], i['author_email']].compact.reject(&:empty?).join(', '), tie: 3)
      q.fact('about it', i['summary'])
      (i['project_urls'] || {}).each_value { |u| repo_link(q, u) }
    end

    def repo_link(q, url)
      m = url.to_s.match(%r{github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?(?:[/#].*)?\z}) or return
      q.link(:code_repository, "https://github.com/#{m[1]}/#{m[2]}", 'says its code is at', tie: 2)
    end

    def github(q)
      head = { 'Accept' => 'application/vnd.github+json' }
      case q.type
      when :code_repository
        m = q.value.match(%r{github\.com/([\w.-]+)/([\w.-]+)}i) or return
        r = q.get("https://api.github.com/repos/#{m[1]}/#{m[2]}", ttl: 3600, headers: head)
        q.fact('about it', r['description'])
        q.fact('made', q.day(r['created_at']), tie: 1)
        q.fact('last push', q.day(r['pushed_at']))
        q.fact('stars', r['stargazers_count'].to_s)
        q.fact('language', r['language'])
        q.fact('state', [r['archived'] && 'archived', r['disabled'] && 'disabled by GitHub'].select(&:itself).join(', '), tone: :warn)
        q.link(:code_platform_account, r.dig('owner', 'login'), 'owned by', tie: 4)
        q.link(:code_repository, r.dig('parent', 'html_url').to_s, 'forked from', tie: 2)
      when :code_platform_account
        return if q.value.include?('/') && !q.value.start_with?('github/')

        r = q.get("https://api.github.com/users/#{q.esc(q.value.delete_prefix('github/').delete_prefix('@'))}", ttl: 3600, headers: head)
        q.fact('kind', r['type'] == 'Organization' ? 'an organization' : nil)
        q.fact('made', q.day(r['created_at']), tie: 1)
        q.fact('calls itself', [r['name'], r['company'], r['location']].compact.join(', '), tie: 1)
        q.fact('says', r['bio'])
        q.fact('has', "#{r['public_repos']} repositories, #{r['followers']} followers")
        q.link(:url, r['blog'].to_s, 'links to', tie: 3) if r['blog'].to_s.start_with?('http')
      when :git_commit
        items = q.get("https://api.github.com/search/commits?q=hash:#{q.value}", ttl: 86_400, headers: head)['items'] || []
        raise Fetch::Missing, 'nothing known' if items.empty?

        c = items.first['commit'] || {}
        q.fact('written', "#{q.day(c.dig('author', 'date'))}: #{c['message'].to_s.lines.first}")
        q.fact('by', c.dig('author', 'name'), tie: 2)
        q.link(:email, c.dig('author', 'email').to_s, 'signed with this address', tie: 4) if c.dig('author', 'email').to_s.match?(/\A\S+@\S+\z/)
        items.first(5).each { |i| q.link(:code_repository, i.dig('repository', 'html_url'), 'in', tie: 3) }
        q.link(:code_platform_account, items.first.dig('author', 'login').to_s, 'by', tie: 4)
      end
    rescue Fetch::Missing
      raise unless %i[code_repository code_platform_account].include?(q.type)

      q.fact('on GitHub', 'not now. Taken down, renamed or private', tone: :warn)
    end

    # ---- extensions, apps, images, models ----

    def firefox_addon(q)
      r = q.get("https://addons.mozilla.org/api/v5/addons/addon/#{q.esc(q.value)}/", ttl: 86_400)
      word = ->(v) { v.is_a?(Hash) ? v['en-US'] || v.values.compact.first : v }
      app(q, word[r['name']], (r['authors'] || []).map { |a| a['name'] }.join(', '), r['created'], r['last_updated'], r['average_daily_users'], word[r['summary']])
      q.fact('may', (r.dig('current_version', 'file', 'permissions') || []).first(12).join(', '))
      q.fact('state', 'disabled', tone: :bad) if r['is_disabled']
    end

    def app(q, name, by, made, updated, users, about = nil)
      q.fact('called', name, tie: 2)
      q.fact('made by', by, tie: 3)
      q.fact('first published', q.day(made)) if made
      q.fact('last updated', q.day(updated)) if updated
      q.fact('users', users.to_s.reverse.scan(/\d{1,3}/).join(',').reverse) if users
      q.fact('about it', about)
    end

    # The store pages have no API, but a page's title says whether it's there and what it's called.
    def store_page(q)
      url = q.type == :chromium_extension_id ? "https://chromewebstore.google.com/detail/#{q.value}" : "https://play.google.com/store/apps/details?id=#{q.esc(q.value)}&hl=en"
      page = q.fetch.get(url, ttl: 86_400).dup.force_encoding(Encoding::UTF_8).scrub
      title = page[%r{<title[^>]*>(.*?)</title>}m, 1] || page[/property="og:title" content="([^"]+)"/, 1]
      name = CGI.unescapeHTML(title.to_s).sub(/\s*-\s*(?:Chrome Web Store|Apps on Google Play)\s*\z/, '').strip
      return q.fact('in the store', 'no. Taken down, or never there', tone: :warn) if name.empty? || name == 'Chrome Web Store'

      q.fact('called', name, tie: 2)
      q.fact('in the store', 'yes, right now')
      users = page[/([\d,.]+[KMB]?\+?)\s*(?:users|downloads)/i, 1]
      q.fact('users', users)
    rescue Fetch::Missing
      q.fact('in the store', 'no. Taken down, or never there', tone: :warn)
    end

    def open_vsx(q)
      r = q.get("https://open-vsx.org/api/#{q.value.split('.', 2).map { |p| q.esc(p) }.join('/')}", ttl: 86_400)
      app(q, r['displayName'] || r['name'], r.dig('publishedBy', 'loginName'), nil, r['timestamp'], r['downloadCount'], r['description'])
      q.fact('publisher', r['verified'] ? 'verified' : 'not verified', tone: r['verified'] ? nil : :warn)
      repo_link(q, r['repository'])
    end

    def app_store(q)
      r = q.get("https://itunes.apple.com/lookup?bundleId=#{q.esc(q.value)}", ttl: 86_400)['results']&.first or raise Fetch::Missing, 'nothing known'
      app(q, r['trackName'], r['sellerName'], r['releaseDate'], r['currentVersionReleaseDate'], nil, r['description'].to_s[0, 300])
    end

    def docker_hub(q)
      name = q.value.sub(%r{\A(?:docker\.io|registry-1\.docker\.io)/}, '').sub(/@.*\z/, '').sub(/:[\w.-]+\z/, '')
      return if name.split('/').first.include?('.') # some other registry

      name = "library/#{name}" unless name.include?('/')
      r = q.get("https://hub.docker.com/v2/repositories/#{name}/", ttl: 3600)
      app(q, name, r['user'], r['date_registered'], r['last_updated'], nil, r['description'])
      q.fact('pulls', r['pull_count'].to_s.reverse.scan(/\d{1,3}/).join(',').reverse)
    rescue Fetch::Missing
      q.fact('on Docker Hub', 'not now. Taken down, private or never there', tone: :warn)
    end

    def hugging_face(q)
      r = q.get("https://huggingface.co/api/models/#{q.value.split('/').map { |p| q.esc(p) }.join('/')}", ttl: 3600)
      app(q, r['id'], r['author'], r['createdAt'], r['lastModified'], nil)
      q.fact('downloads', r['downloads'].to_s)
      risky = (r['siblings'] || []).map { |s| s['rfilename'].to_s }.grep(/\.(?:pkl|pickle|bin|pt|pth|ckpt|joblib)\z/i)
      q.fact('careful', "#{risky.first(4).join(', ')} can run code just by being loaded", tone: :warn) if risky.any?
    end

    # Microsoft says which tenant a domain belongs to, to anyone who asks. Two domains in one
    # tenant are the same organization, or the same person.
    def tenant(q)
      base = q.type == :domain ? registrable(q.value) : q.value
      r = begin
        q.get("https://login.microsoftonline.com/#{q.esc(base)}/v2.0/.well-known/openid-configuration", ttl: 86_400)
      rescue Fetch::Failed => e
        raise e.message.include?('said 400') ? Fetch::Missing.new('nothing known') : e
      end
      id = r['issuer'].to_s[/\h{8}(?:-\h{4}){3}-\h{12}/] or raise Fetch::Missing, 'nothing known'
      if q.type == :domain then q.link(:azure_tenant_id, id, 'its Microsoft 365 tenant', tie: 5)
      else q.fact('tenant', 'it exists')
      end
      q.fact('tenant region', r['tenant_region_scope'])
    end

    def ens(q)
      return unless q.value.downcase.end_with?('.eth')

      r = q.get("https://api.ensideas.com/ens/resolve/#{q.esc(q.value.downcase)}", ttl: 3600)
      a = r['address'].to_s
      a.match?(/\A0x\h{40}\z/) ? q.link(:eth, a.downcase, 'points at', tie: 5) : q.fact('points at', 'nothing')
    end

    def cwe(q)
      r = q.get("https://cwe-api.mitre.org/api/v1/cwe/weakness/#{q.value[/\d+/]}", ttl: 7 * 86_400)['Weaknesses']&.first or raise Fetch::Missing, 'nothing known'
      q.fact('called', r['Name'])
      q.fact('what', r['Description'])
      q.fact('how often it works out', r['LikelihoodOfExploit'])
      q.link(:url, "https://cwe.mitre.org/data/definitions/#{q.value[/\d+/]}.html", 'written up here', common: true, tie: 0)
    end

    def nvd(q)
      r = q.get("https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=#{q.esc(q.value)}&resultsPerPage=30", ttl: 86_400)
      q.fact('known vulnerabilities', r['totalResults'].to_s, tone: r['totalResults'].to_i.positive? ? :warn : nil)
      (r['vulnerabilities'] || []).each do |v|
        score = (v.dig('cve', 'metrics') || {}).values.flatten.filter_map { |m| m.dig('cvssData', 'baseScore') if m.is_a?(Hash) }.max
        q.link(:cve, v.dig('cve', 'id'), 'has', note: score && "severity #{score}", hot: score.to_f >= 9, tie: 0)
      end
    end

    T = ->(id, title, types, where) { Source.new(id, title, types, where) }
    MORE = [
      T[:locked_files, 'MISP ransomware', %i[ransomware_extension ransom_note file], :local],
      T[:lolrmm, 'LOLRMM', %i[rmm_tool software file process domain], :local],
      T[:loldrivers, 'LOLDrivers', %i[driver file], :local],
      T[:sslbl, 'SSL blacklist', %i[ja3 x509_fingerprint sha1], :local],
      T[:tenant, 'Microsoft tenants', %i[domain azure_tenant_id], 'login.microsoftonline.com'],
      T[:osv, 'OSV', %i[package], 'api.osv.dev'],
      T[:registry, 'npm and PyPI', %i[package], 'registry.npmjs.org, pypi.org'],
      T[:github, 'GitHub', %i[code_repository code_platform_account git_commit], 'api.github.com'],
      T[:firefox_addon, 'Firefox add-ons', %i[firefox_extension_id], 'addons.mozilla.org'],
      T[:store_page, 'the store', %i[chromium_extension_id android_package], 'chromewebstore.google.com, play.google.com'],
      T[:open_vsx, 'Open VSX', %i[ide_extension_id], 'open-vsx.org'],
      T[:app_store, 'App Store', %i[ios_bundle_id], 'itunes.apple.com'],
      T[:docker_hub, 'Docker Hub', %i[container_image], 'hub.docker.com'],
      T[:hugging_face, 'Hugging Face', %i[ai_model], 'huggingface.co'],
      T[:ens, 'ENS', %i[blockchain_domain], 'api.ensideas.com'],
      T[:cwe, 'MITRE CWE', %i[weakness], 'cwe-api.mitre.org'],
      T[:nvd, 'NVD', %i[cpe], 'services.nvd.nist.gov']
    ].each { |s| s.run = method(s.id) }.freeze
  end
end
