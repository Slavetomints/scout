# frozen_string_literal: true

require 'cgi'
require 'json'
require 'set'
require_relative 'case'
require_relative 'tui'
require_relative 'explain'

module Scout
  # A case written down: Markdown for notes and reports, a graph for the browser, and plain
  # text for the terminal.
  module Write
    TONES = { bad: :red, warn: :gold, good: :green }.freeze

    module_function

    def order
      @order ||= Sources::ALL.map(&:title).uniq.each_with_index.to_h
    end

    # The facts in reading order: the indicator's own first, then its host's.
    def facts(report)
      report.facts.each_with_index.sort_by { |f, i| [f.about ? 1 : 0, order[f.source] || 99, i] }.map(&:first)
    end

    # Hot ones first, then by how much they'd mean, what everybody shares last.
    def links(report)
      report.links.each_with_index.sort_by { |l, i| [l.hot ? 0 : 1, l.common ? 1 : 0, -l.tie.to_f, i] }.map(&:first)
    end

    # Everything the dashboard and the report show about one indicator.
    THEMES = [
      ['Read from it', ['reading it', 'your paste', 'your file']], ['On a list', ['OFAC sanctions', 'Ransomwhere', 'ransomware.live', 'leak site claims', 'CISA exploited list', 'Spamhaus DROP', 'Feodo Tracker', 'Tor exits', 'SSL blacklist', 'MISP ransomware', 'LOLDrivers', 'LOLRMM', 'LOLBAS', 'VirusTotal', 'abuse.ch', 'OSV', 'CIRCL hashlookup', 'GreyNoise']],
      ['Who and what it is', ['MISP and ATT&CK', 'CVE record', 'EPSS', 'IEEE makers', 'MITRE CWE', 'NVD', 'GitHub', 'npm and PyPI', 'Firefox add-ons', 'the store', 'Open VSX', 'App Store', 'Docker Hub', 'Hugging Face', 'ENS']],
      ['Registration', ['RDAP', 'Microsoft tenants']], ['Where it lives', ['DNS', 'RIPEstat', 'Shodan InternetDB']], ['Certificates', ['Cert Spotter', 'crt.sh']], ['Seen on the web', ['urlscan', 'Wayback Machine']],
      ['Money', ['mempool.space', 'Ethplorer', 'TronGrid', 'Solana']], ['Reports', ['OTX']]
    ].freeze

    def page(r, kase)
      {
        id: r.id, type: r.type, kind: IOC::KINDS[r.type] || (file?(r) ? 'a file' : 'pasted text'), group: Kinds.group(r.type), value: r.value, safe: r.type == :paste ? r.value : IOC.defang(r.type, r.value),
        what: r.type == :paste ? "What was in #{file?(r) ? 'that file' : 'the text you pasted'}. Pick what to look up." : Explain.kind(r.type), at: r.at.strftime('%b %-d, %Y %-l:%M %p'), waiting: r.waiting, changes: r.changes,
        leads: r.leads.map { |l| { name: l.name, kind: l.kind, why: l.why, source: l.source, link: l.link, id: l.kind == :sanction ? nil : "name:#{l.name}" } },
        groups: themes(r).map do |(about, name), list|
          { name: name, about: about, facts: list.map { |f| { label: f.label, value: f.value, source: f.source, tone: f.tone, means: Explain.fact(f.label), open: f.value[%r{\Ahttps://web\.archive\.org/\S+\z}] } } }
        end,
        links: links(r).map { |l| { id: "#{l.type}:#{l.value}", type: l.type, kind: IOC::KINDS[l.type], group: Kinds.group(l.type), value: l.value, rel: l.rel, note: l.note, source: l.source, hot: l.hot, common: l.common, means: Explain.link(l.rel), done: !kase["#{l.type}:#{l.value}"].nil?, open: readable(l) } },
        ties: ties_data(kase.ties.select { |t| t.how.key?(r.id) }), asked: r.asked.transform_values(&:to_s)
      }
    end

    def file?(r) = r.type == :paste && r.facts.any? { |f| f.source == 'your file' }

    # Pages about it that are fine to open: write-ups, searches, the archive's copy.
    def readable(link) = (link.value if link.type == :url && ['written up here', 'search by hand'].include?(link.rel))
    def pages(r) = r.leads.map(&:link) + r.links.map { |l| readable(l) } + r.facts.map { |f| f.value[%r{\Ahttps://web\.archive\.org/\S+\z}] }

    def ties_data(ties)
      ties.map { |t| { strength: t.strength, means: Explain::TIES[t.strength], what: t.what, value: t.type ? IOC.defang(t.type, t.value) : t.value, id: t.type && "#{t.type}:#{t.value}", n: t.how.size, how: t.how.first(40).map { |id, how| { id: id, value: id.split(':', 2).last, how: how } } } }
    end

    # ---- the terminal ----

    # What the AI handed in, for the terminal.
    def findings_text(found, cols)
      wrap = ->(text, dent) { Text.wrap(text, cols - dent).map { |l| ' ' * dent + l } }
      out = [*wrap[found['answer'], 0], '']
      found['claims'].each do |c|
        out.push(*wrap["#{c['says']} (#{c['sure']} confidence)", 2])
        out.push(*wrap["Against it: #{c['against']}", 4].map { |l| Style.paint(l, :gold) }) if c['against']
        c['refs'].first(6).each { |r| out.push(*wrap["#{r['id']}  #{r['label']}: #{r['value']} (#{r['source']})", 4].map { |l| Style.paint(l, :dim) }) }
        out << ''
      end
      out << Style.paint('Suggested alignments, yours to keep or not', :purple, bold: true) << '' if found['alignments'].to_a.any?
      found['alignments'].to_a.each { |a| out.push(*wrap["#{a['id'].split(':', 2).last}: #{a['to']}, #{a['sure']} confidence. #{a['why']}", 2]) }
      out << '' << Style.paint('What it would check next', :purple, bold: true) << '' if found['next'].to_a.any?
      found['next'].to_a.each { |n| out.push(*wrap["- #{n}", 2]) }
      out << '' << Style.paint("Written by an AI (#{found['model']}) from this case. Check it before you rely on it.", :dim)
      out.join("\n")
    end

    # What your other cases say about it, a line each.
    def seen_lines(seen)
      seen.flat_map do |s|
        when_ = s.at ? Time.iso8601(s.at).strftime(' on %Y-%m-%d') : ''
        ["#{s.title || s.case_name}#{when_}: #{s.how}#{", #{s.verdict}" if s.verdict}", *s.aligned.map { |a| "you aligned it with #{a['to']}, #{a['sure']} confidence" }, *(s.note ? [s.note.tr("\n", ' ')] : [])]
      end
    end

    def text(report, cols: 100, max: 25, seen: [])
      out = []
      out << "#{Style.paint(IOC::KINDS[report.type], :dim)} #{Style.paint(report.value, :pink, bold: true)}"
      if seen.any?
        out << '' << Style.paint('You have seen this before', :purple, bold: true)
        seen_lines(seen).each { |l| out << "  #{l}" }
      end
      if report.leads.any?
        out << '' << Style.paint('Who people say it is', :purple, bold: true)
        report.leads.each { |l| out << "  #{Style.paint(l.name, :pink, bold: true)}#{Style.paint("  #{l.why} (#{l.source})", :dim)}" }
      end
      out.concat(fact_lines(report, cols))
      list = links(report)
      if list.any?
        out << '' << Style.paint('What it leads to', :purple, bold: true)
        list.first(max).each do |l|
          note = l.note.to_s.empty? ? '' : "  #{l.note}"
          out << "  #{Style.paint(l.value, l.hot ? :red : l.common ? :dim : :blue)}#{Style.paint("  #{l.rel}#{note}", :dim)}"
        end
        out << Style.paint("  and #{list.size - max} more (scout -s shows all)", :dim) if list.size > max
      end
      out << '' << 'Nothing known about it.' if report.empty?
      out << '' << Style.paint(asked(report), :dim)
      out.join("\n")
    end

    def fact_lines(report, cols)
      out = []
      about = :none
      wide = [report.facts.map { |f| Text.width(f.label) }.max.to_i, 22].min
      facts(report).each do |f|
        if f.about != about
          out << '' << Style.paint(f.about ? "About #{f.about}" : 'What is known', :purple, bold: true)
          about = f.about
        end
        first, *rest = Text.wrap(f.value, [cols - wide - 5, 20].max)
        out << "  #{Style.paint(Text.pad(f.label, wide), :dim)}  #{Style.paint(first, TONES[f.tone])}"
        rest.each { |l| out << "  #{' ' * wide}  #{Style.paint(l, TONES[f.tone])}" }
      end
      out
    end

    def asked(report)
      s = "#{several(report.asked.count { |_, v| %i[ok nothing].include?(v) }, 'source')} answered"
      s += ". No answer: #{report.failed.map { |k, v| "#{k} (#{v})" }.join(', ')}" if report.failed.any?
      s += ". Left out: #{report.skipped.group_by { |_, v| v.delete_prefix('skipped: ') }.map { |why, l| "#{l.map(&:first).join(', ')} (#{why})" }.join(', ')}" if report.skipped.any?
      s
    end

    def ties_text(ties)
      return 'Nothing in common that scout can see.' if ties.empty?

      ties.map do |t|
        color = { 'strong' => :pink, 'some' => :gold, 'weak' => :dim }[t.strength]
        "#{Style.paint(t.strength.ljust(6), color, bold: true)}  #{t.what}: #{t.value}\n" +
          t.how.map { |id, how| Style.paint("          #{id.split(':', 2).last}  (#{how})", :dim) }.join("\n")
      end.join("\n")
    end

    # ---- Markdown ----

    def cell(str) = str.to_s.gsub('|', '\\|').gsub(/([\[\]<>*_`])/, '\\\\\1')
    # A value that has indicators somewhere in it, with every one of them defanged. The
    # archive's copy is the exception, being the one place that's fine to click.
    def calm(str)
      return str if str.start_with?('https://web.archive.org/')

      hits = IOC.extract(str).select { |h| %i[url domain onion ipv4 ipv6 email].include?(h.type) }.sort_by { |h| -h.value.length }
      hits.inject(str) { |s, h| s.gsub(/(?<![\w.@-])#{Regexp.escape(h.value)}(?![\w-])/i) { |m| IOC.defang(h.type, m) } }
    end

    def safe(type, value) = "`#{IOC.defang(type, value).delete('`')}`"

    def markdown(kase, only: nil)
      real = kase.reports.reject { |r| r.type == :paste || (only && !only.include?(r.id)) }
      out = ["# #{cell(kase.title)}", '']
      by = [kase.about['tlp'], kase.about['author'] && cell(kase.about['author'])].compact
      out.push(by.map { |b| "**#{b}**" }.join('  '), '') if by.any?
      out.push(calm(kase.about['words']), '') if kase.about['words']
      out << "#{several(real.size, 'indicator')}, looked up #{real.map(&:at).min&.strftime('%Y-%m-%d')} with scout. Indicators are defanged; links to write-ups and the web archive are live." << ''
      ties = Ties.find(real, kase.aligned)
      out.concat(ties_markdown(ties)) if real.size > 1
      out.concat(mermaid(real, ties)) if real.size > 1
      real.each { |r| out.concat(report_markdown(r, kase)) }
      "#{out.join("\n").strip}\n"
    end

    def ties_markdown(ties)
      return ['## What ties them together', '', 'Nothing scout can see.', ''] if ties.empty?

      rows = ties.first(30).map do |t|
        value = t.type ? safe(t.type, t.value) : cell(calm(t.value))
        "| #{t.strength} | #{cell(t.what)} | #{value} | #{t.how.map { |id, how| "#{safe(*split(id))} (#{cell(how)})" }.join('<br>')} |"
      end
      ['## What ties them together', '', '| How strong | What | Shared | By |', '| --- | --- | --- | --- |', *rows, '']
    end

    def split(id)
      type, value = id.split(':', 2)
      [type.to_sym, value]
    end

    def mermaid(looked, ties)
      num = looked.each_with_index.to_h { |r, i| [r.id, "n#{i}"] }
      quote = ->(s) { "\"#{CGI.escapeHTML(Text.fit(s, 48)).gsub('"', '#quot;')}\"" }
      nodes = looked.map { |r| "  #{num[r.id]}[#{quote[IOC.defang(r.type, r.value)]}]" }
      edges = looked.select { |r| num[r.from] }.map { |r| "  #{num[r.from]} -->|#{quote[r.rel.to_s]}| #{num[r.id]}" }
      edges += ties.select { |t| t.weight >= 2 && t.how.size == 2 }.first(12).map { |t| "  #{num[t.how.keys[0]]} -.-|#{quote[t.what]}| #{num[t.how.keys[1]]}" }
      ['## Trail', '', '```mermaid', 'graph LR', *nodes, *edges, '```', '']
    end

    def report_markdown(r, kase)
      out = ["## #{IOC::KINDS[r.type]}: #{safe(r.type, r.value)}", '']
      out.push("**Verdict: #{kase.verdict(r.id)}**", '') if kase.verdict(r.id)
      out.push(calm(kase.text(r.id)), '') if kase.text(r.id)
      (kase.aligned[r.id] || []).each { |a| out << "- Aligned with **#{cell(a['to'])}**, #{a['sure']} confidence#{": #{cell(calm(a['why'].tr("\n", ' ')))}" unless a['why'].to_s.empty?}" }
      out << '' if kase.aligned[r.id]
      r.leads.each { |l| out << "- **#{cell(l.name)}**: #{cell(l.why)} (#{cell(l.source)})" }
      out << '' if r.leads.any?
      rows = facts(r).map { |f| "| #{cell(f.about ? "#{f.label} (host)" : f.label)} | #{cell(calm(f.value))} | #{cell(f.source)} |" }
      out.push('| What | Value | Source |', '| --- | --- | --- |', *rows, '') if rows.any?
      list = links(r).reject(&:common)
      out.push('| Leads to | How | Note |', '| --- | --- | --- |', *list.first(40).map { |l| "| #{safe(l.type, l.value)} | #{cell(l.rel)} | #{cell(calm(l.note.to_s))} |" }, '') if list.any?
      refs = r.links.select { |l| l.rel == 'written up here' }
      out.push("Written up: #{refs.map { |l| "<#{l.value}>" }.join(', ')}", '') if refs.any?
      out.push("#{asked(r)}. #{r.at.strftime('%Y-%m-%d %H:%M %Z')}.", '')
    end

    # ---- the graph ----

    # What the page draws: everything looked at, what those share, and the best few leads each.
    def graph(kase, per: 14, ids: nil)
      nodes = {}
      edges = []
      looked = kase.reports.reject { |r| r.type == :paste || (ids && !ids.include?(r.id)) }
      put = lambda do |type, value, size, extra = {}|
        nodes["#{type}:#{value}"] ||= { id: "#{type}:#{value}", type: type, kind: IOC::KINDS[type], group: Kinds.group(type), label: IOC.defang(type, value), size: size, **extra }
      end
      looked.each do |r|
        put[r.type, r.value, 3]
      end
      uses = looked.flat_map { |r| r.links.map { |l| "#{l.type}:#{l.value}" } }.tally
      looked.each do |r|
        ranked = links(r)
        keep = ranked.first(per) | ranked.select { |l| l.hot || uses["#{l.type}:#{l.value}"] > 1 || nodes.key?("#{l.type}:#{l.value}") }
        keep.each do |l|
          put[l.type, l.value, uses["#{l.type}:#{l.value}"] > 1 ? 2 : 1, { hot: l.hot, common: l.common, note: l.note }]
          edges << { a: r.id, b: "#{l.type}:#{l.value}", rel: l.rel, common: l.common, hot: l.hot }
        end
        r.leads.select { |l| l.score >= 2 }.first(3).each do |l|
          put[:name, l.name, 2, { hot: true }]
          edges << { a: r.id, b: "name:#{l.name}", rel: "#{l.source} says so", hot: true }
        end
      end
      # Shared facts (a registrant, an ownership token) are dots of their own.
      yours(kase, looked, nodes, edges)
      Ties.find(looked).select { |t| t.type.nil? && t.what != 'named as' && t.weight >= 1 }.first(40).each do |t|
        id = "fact:#{t.what}=#{t.value}"
        nodes[id] = { id: id, type: :fact, kind: t.what, label: Text.fit(t.value, 60), size: 2 }
        t.how.each_key { |r| edges << { a: r, b: id, rel: t.what } }
      end
      { name: kase.name, nodes: nodes.values, edges: edges, places: kase.places }
    end

    # What you put on the graph yourself: alignments, links and verdicts.
    def yours(kase, looked, nodes, edges)
      ids = looked.map(&:id)
      dot = lambda do |id, size|
        type, value = split(id)
        nodes[id] ||= { id: id, type: type, kind: IOC::KINDS[type], group: Kinds.group(type), label: IOC.defang(type, value), size: size } if IOC::KINDS.key?(type) && value
      end
      kase.aligned.slice(*ids).each do |id, list|
        list.each do |a|
          # The same crew under another spelling is still one dot.
          to = nodes.keys.find { |k| k.casecmp?("name:#{a['to']}") } || "name:#{a['to']}"
          dot[to, 2]
          edges.reject! { |e| e[:a] == id && e[:b] == to }
          edges << { a: id, b: to, rel: "aligned, #{a['sure']} confidence", mine: true }
        end
      end
      kase.drawn.each do |d|
        next unless ids.include?(d['a']) || ids.include?(d['b'])
        next unless [d['a'], d['b']].all? { |id| nodes[id] || dot[id, 2] }

        edges << { a: d['a'], b: d['b'], rel: d['why'], mine: true, drawn: true }
      end
      kase.notes.each { |id, n| nodes[id][:verdict] = n['verdict'] if nodes[id] && n['verdict'] }
    end

    # Puts it beside the case and says where, readable by nobody else.
    def save(kase, ext, text)
      path = kase.path(ext)
      FileUtils.mkdir_p(File.dirname(path), mode: 0o700)
      File.write(path, text, perm: 0o600)
      path
    end
  end
end
