# frozen_string_literal: true

require_relative 'write'
require_relative 'timeline'

module Scout
  # The report: the whole case as one HTML file, and the pieces of it the window shows too.
  module Write
    module_function

    SHARE = File.expand_path('../../share', __dir__)

    # A page out of share/, with every /*file.js*/ in it replaced by that file.
    def template(name) = File.read(File.join(SHARE, name)).gsub(%r{^[ ]*/\*([\w-]+\.(?:js|css))\*/$}) { File.read(File.join(SHARE, Regexp.last_match(1))) }

    # JSON that can sit inside a script tag, whatever anybody put in a page title.
    def inline(data) = JSON.generate(data).gsub('<', '\u003c').gsub("\u2028", '\u2028').gsub("\u2029", '\u2029')

    # The whole case as one file: an overview, the graph, and a page for each indicator with
    # everything explained. Works offline, sends nothing anywhere, and prints on white.
    def report(kase, title: '', only: nil, explain: true, graph: true, timeline: true)
      real = kase.tree.map(&:first).reject { |r| r.type == :paste || (only && !only.include?(r.id)) }
      raise ArgumentError, 'nothing to report yet' if real.empty?

      title = Text.clean(title).strip.then { |t| t.empty? ? kase.title : t }
      ties = Ties.find(real, kase.aligned)
      at = real.each_with_index.to_h { |r, i| [r.id, "i#{i + 1}"] }
      when_ = self.when(real) if timeline
      when_ = nil if when_ && when_[:events].empty?
      nav = [%(<a class="top" href="#overview"><span>Overview</span></a>), (%(<a class="top" href="#graph"><span>Graph</span></a>) if graph), (%(<a class="top" href="#timeline"><span>Timeline</span></a>) if when_)]
      real.group_by { |r| IOC::KINDS[r.type] }.each do |kind, list|
        nav << "<h2>#{h(kind)}</h2>"
        list.each { |r| nav << %(<a href="##{at[r.id]}" data-kind="#{r.type}" data-group="#{Kinds.group(r.type)}"><span>#{h(middle(IOC.defang(r.type, r.value), 30))}</span></a>) }
      end
      pages = [overview(kase, title, real, ties, at), (MAP if graph), (timeline_html(when_, at) if when_), *real.map { |r| thing(r, at, ties, kase) }]
      when_[:lanes].each { |l| l[:page] = at[l[:id]] } if when_
      if graph
        data = self.graph(kase, ids: real.map(&:id))
        data[:nodes].each { |n| n[:page] = at[n[:id]] if at[n[:id]] }
      end
      fill = { '{{TITLE}}' => h(title), '{{NAV}}' => nav.compact.join("\n  "), '{{PAGES}}' => pages.compact.join("\n"), '{{MODE}}' => explain ? '' : 'brief', '{{CHECKED}}' => explain ? 'checked' : '', '/*DATA*/null' => graph ? inline(data) : 'null', '/*WHEN*/null' => when_ ? inline(when_) : 'null' }
      template('report.html').gsub(Regexp.union(fill.keys)) { |m| fill[m] }
    end

    MAP = <<~HTML
      <article id="graph" class="map"><h2>Graph</h2>
      <canvas id="c" tabindex="0" aria-label="The case as a graph. The other pages say the same in words."></canvas>
      <div class="bar"><input type="search" id="find" placeholder="find in the graph" aria-label="Find in the graph">
      <select id="layout" aria-label="Layout"><option value="loose">loose</option><option value="tree">tree</option><option value="rings">rings</option></select>
      <label><input type="checkbox" id="words"> label the lines</label><label><input type="checkbox" id="lone" checked> single leads</label>
      <label><input type="checkbox" id="commons"> what everyone shares</label><button id="zfit">fit it all</button></div></article>
    HTML

    def h(str) = CGI.escapeHTML(str.to_s)
    def middle(str, keep) = str.length <= keep ? str : "#{str[0, (keep + 1) / 2]}\u2026#{str[-(keep / 2 - 1)..]}"
    def several(num, one, many = "#{one}s") = "#{num} #{num == 1 ? one : many}"
    def listed(all) = all.size < 3 ? all.join(' and ') : "#{all[0..-2].join(', ')} and #{all[-1]}"

    TELLING = ['registered', 'known as', 'severity', 'received', 'announced by', 'called', 'made by', 'decodes to', 'what', 'this spot', 'that is'].freeze

    # The two things most worth knowing about one, in a line.
    def short(r)
      rank = ->(f) { { bad: 0, warn: 1, good: 4 }[f.tone] || (TELLING.include?(f.label) ? 2 : 3) }
      most = facts(r).reject { |f| f.about || ['could also be', 'OTX notes'].include?(f.label) }.each_with_index.sort_by { |f, i| [rank[f], i] }.first(2).map(&:first)
      Text.fit(most.map { |f| "#{f.label}: #{f.value}" }.join('. '), 200)
    end

    # ---- when ----

    # Every dated thing, a line for each indicator that has any, and what started together.
    def when(reports)
      events = Timeline.events(reports)
      have = events.group_by(&:id)
      lanes = reports.select { |r| have[r.id] }.sort_by { |r| have[r.id].first.on }
      name = ->(id) { IOC.defang(*split(id)) }
      {
        lanes: lanes.map { |r| { id: r.id, type: r.type, group: Kinds.group(r.type), label: name[r.id] } },
        events: events.map { |e| { id: e.id, on: e.on, what: e.what, detail: e.detail && calm(e.detail), kind: e.kind, source: e.source } },
        together: Timeline.together(events).map { |g| { from: g.first.on, to: g.last.on, who: g.map { |e| { id: e.id, label: name[e.id], what: e.what, on: e.on } } } }
      }
    end

    def together_html(w, at)
      return '' if w[:together].empty?

      rows = w[:together].map { |g| "<div class=\"tie\"><b>#{g[:from]}#{" to #{g[:to]}" if g[:to] != g[:from]}</b><ul>#{g[:who].map { |x| "<li><a class=\"mono\" href=\"##{at[x[:id]]}\">#{h(x[:label])}</a>, #{h(x[:what])}#{" #{x[:on]}" if g[:to] != g[:from]}</li>" }.join}</ul></div>" }
      "<h3>Started within days of each other</h3>#{rows.join}"
    end

    def timeline_html(w, at)
      rows = w[:events].map { |e| "<tr><td class=\"k\">#{e[:on]}</td><td class=\"mono\"><a class=\"mono\" href=\"##{at[e[:id]]}\">#{h(IOC.defang(*split(e[:id])))}</a></td><td>#{h(e[:what])}#{"<div class=\"src\">#{h(e[:detail])}</div>" if e[:detail]}</td><td class=\"k src\">#{h(e[:source])}</td></tr>" }
      %(<article id="timeline" class="over"><h2>Timeline</h2><div id="lanes"></div>#{together_html(w, at)}<h3>Every date</h3><div class="scroll"><table><tr><th>When</th><th>Indicator</th><th>What</th><th>Source</th></tr>#{rows.join}</table></div></article>)
    end

    # What a reader wants before anything else: who, how sure, and what connects it.
    def summary(kase, real, ties, me: nil)
      out = ["#{several(real.size, 'indicator')}, looked up #{[real.map(&:at).min, real.map(&:at).max].map { |t| t.strftime('%B %-d, %Y') }.uniq.join(' to ')}."]
      out.concat(judged(kase, real, me)) if me
      named = real.flat_map { |r| r.leads.reject { |l| l.kind == :sanction }.first(3).map { |l| [l.name, r, l] } }.group_by { |n, _, _| n.downcase }.values.sort_by { |l| [-l.map { |_, r, _| r.id }.uniq.size, -l.map { |_, _, x| x.score }.max] }
      # One stray report isn't worth the first line; its page still shows it.
      if (top = named.find { |l| l.map { |_, r, _| r.id }.uniq.size > 1 || l.any? { |_, _, x| x.score >= 2 } })
        on = top.map { |_, r, _| r.id }.uniq.size
        by = top.flat_map { |_, _, l| l.source.split(', ') }.uniq
        out << "#{on == real.size && on > 1 ? (on == 2 ? 'Both' : 'All of them') : on == 1 && real.size == 1 ? 'It' : "#{on} of #{real.size}"} #{on == 1 && real.size == 1 ? 'is' : 'are'} linked to #{top[0][0]} by #{listed(by)}. That's their word for it, and each page says why.".sub(/\A1 of (\d+) are/, '1 of \\1 is')
      else out << (named.any? ? 'Only stray reports put a name to any of it.' : 'Nobody scout asked puts a name to any of it.')
      end
      hard = ties.select { |t| t.strength == 'strong' && !['named as', 'aligned with'].include?(t.what) }
      if hard.any? then out << "#{several(hard.size, 'strong tie')} between them, starting with #{hard[0].type ? 'the' : 'a shared'} #{hard[0].what} #{hard[0].type ? IOC.defang(hard[0].type, hard[0].value) : calm(hard[0].value)}."
      elsif ties.any? then out << (ties.any? { |t| t.what == 'named as' } ? 'Apart from the name, nothing ties them together strongly.' : 'Nothing ties them together strongly.')
      end
      listed_as = real.select { |r| r.leads.any? { |l| l.kind == :sanction } }
      out << "#{several(listed_as.size, 'of them is', 'of them are')} under US sanctions.".sub('1 of them is', real.size == 1 ? 'It is' : '1 of them is') if listed_as.any?
      out
    end

    TLP_INK = { 'TLP:CLEAR' => '#ffffff', 'TLP:GREEN' => '#33ff00', 'TLP:AMBER' => '#ffc000', 'TLP:AMBER+STRICT' => '#ffc000', 'TLP:RED' => '#ff2b2b' }.freeze

    # The marking, in the colors FIRST says it has.
    def tlp_html(kase) = (%(<span class="tlp" style="color:#{TLP_INK[kase.about['tlp']]}">#{h(kase.about['tlp'])}</span>) if TLP_INK[kase.about['tlp']])
    def paragraphs(text) = text.split(/\n{2,}/).map { |p| "<p>#{h(calm(p)).gsub("\n", '<br>')}</p>" }.join

    # Who whoever wrote this says is behind it, with how sure they are.
    def judged(kase, real, me)
      all = real.flat_map { |r| (kase.aligned[r.id] || []).map { |a| [a['to'], a['sure']] } }.group_by { |to, _| to.downcase }.values.sort_by { |l| -l.size }
      all.map do |l|
        sure = l.map(&:last).uniq.sort_by { |x| Case::SURE.index(x) }
        n = real.size == 1 ? 'it' : l.size == real.size ? (l.size == 2 ? 'both' : 'all of them') : "#{l.size} of #{real.size}"
        "#{me ? "#{me} align" : "#{kase.about['author'] || 'The analyst'} aligns"} #{n} with #{l[0][0]}, with #{sure.join(' to ')} confidence."
      end
    end

    def overview(kase, title, real, ties, at)
      out = [%(<article id="overview" class="over"><h2>#{h(title)}</h2>)]
      by = [tlp_html(kase), (h(kase.about['author']) if kase.about['author']), Time.now.strftime('%B %-d, %Y')].compact
      out << %(<p class="by">#{by.join(' ')}</p>)
      mine = [(paragraphs(kase.about['words']) if kase.about['words']), *judged(kase, real, nil).map { |x| "<p>#{h(x)}</p>" }].compact
      out << %(<div class="mine">#{mine.join}</div><h3>What the services say</h3>) if mine.any?
      summary(kase, real, ties).each { |s| out << %(<p class="lede">#{h(s)}</p>) }
      if real.size > 1
        out << '<h3>What ties them together</h3>'
        out << (ties.empty? ? '<p>Nothing scout can see, which doesn\'t prove there\'s nothing.</p>' : ties.first(25).map { |t| tie_html(t, at) }.join)
      end
      verdicts = real.any? { |r| kase.verdict(r.id) }
      rows = real.map do |r|
        "<tr><td class=\"mono\"><a class=\"mono\" href=\"##{at[r.id]}\">#{h(IOC.defang(r.type, r.value))}</a></td><td class=\"k\">#{h(IOC::KINDS[r.type])}</td>#{"<td class=\"k\">#{verdict_html(kase, r)}</td>" if verdicts}<td>#{r.leads.any? ? "<b class=\"strong\">#{h(r.leads.first(3).map(&:name).join(', '))}</b><br>" : ''}#{h(calm(short(r)))}</td></tr>"
      end
      out << "<h3>Everything in it</h3><div class=\"scroll\"><table><tr><th>Indicator</th><th>Kind</th>#{'<th>Verdict</th>' if verdicts}<th>In short</th></tr>#{rows.join}</table></div>"
      quiet = real.flat_map { |r| r.failed.keys }.tally
      out << %(<p class="asked">Made with scout. Indicators are defanged. Nothing here was contacted: every line comes from a service that already knew, and says which.#{quiet.any? ? " Not everyone answered (#{h(quiet.map { |k, n| "#{k}#{n > 1 ? " #{n} times" : ''}" }.join(', '))}), so something may be missing." : ''}</p></article>)
      out.join("\n")
    end

    def tie_html(t, at, but = nil)
      who = t.how.reject { |id, _| id == but }
      by = who.first(15).map { |id, how| "<li>#{at[id] ? "<a class=\"mono\" href=\"##{at[id]}\">#{h(IOC.defang(*split(id)))}</a>" : h(IOC.defang(*split(id)))}, #{h(how)}</li>" }
      %(<div class="tie"><b class="#{t.strength}">#{t.strength}</b> #{h(t.what)}: <span class="mono">#{h(t.type ? IOC.defang(t.type, t.value) : calm(t.value))}</span><ul>#{by.join}#{"<li>and #{who.size - 15} more</li>" if who.size > 15}</ul><div class="means">#{h(Explain::TIES[t.strength])}</div></div>)
    end

    # One indicator's own page.
    def verdict_html(kase, r) = (v = kase.verdict(r.id)) && %(<span class="verdict #{v}">#{v}</span>)

    def thing(r, at, ties, kase)
      out = [%(<article id="#{at[r.id]}"><div class="kind">#{h(IOC::KINDS[r.type])}</div><h2>#{h(IOC.defang(r.type, r.value))}</h2><p class="what">#{h(Explain.kind(r.type))}</p>)]
      if kase.notes[r.id] || kase.aligned[r.id]
        with = (kase.aligned[r.id] || []).map { |a| "<p>Aligned with <b>#{h(a['to'])}</b>, #{h(a['sure'])} confidence#{' (suggested by an AI, accepted by the author)' if a['by']}.#{" #{h(calm(a['why'])).gsub("\n", '<br>')}" unless a['why'].to_s.empty?}</p>" }.join
        out << %(<div class="mine">#{verdict_html(kase, r)}#{with}#{paragraphs(kase.text(r.id)) if kase.text(r.id)}</div>)
      end
      out << "<h3>Who people say it is</h3><div class=\"who\">#{r.leads.map { |l| "<div><b>#{h(l.name)}</b><span class=\"src\">#{h(calm(l.why))} (#{h(l.source)})#{out_link(l.link, ' read it')}</span></div>" }.join}</div>" if r.leads.any?
      themes(r).each do |(about, name), list|
        before = nil
        rows = list.map do |f|
          means = Explain.fact(f.label) unless before == f.label
          label, before = before == f.label ? '' : f.label, f.label
          "<div class=\"fact\"><dt>#{h(label)}</dt><dd#{f.tone ? " class=\"#{f.tone}\"" : ''}>#{f.value.start_with?('https://web.archive.org/') ? out_link(f.value, 'the archived copy') : h(calm(f.value))}<span class=\"src\">#{h(f.source)}</span></dd>#{"<dd class=\"means\">#{h(means)}</dd>" if means}</div>"
        end
        out << "<h3>#{h(name)}#{h(", about #{IOC.defang(*IOC.identify(about))}") if about}</h3><dl>#{rows.join}</dl>"
      end
      mine = ties.select { |t| t.how.key?(r.id) }
      out << "<h3>In common with the rest</h3>#{mine.first(12).map { |t| tie_html(t, at, r.id) }.join}" if mine.any?
      own = kase.drawn.select { |d| [d['a'], d['b']].include?(r.id) }.map { |d| [d['a'] == r.id ? d['b'] : d['a'], d['why']] }
      out << "<h3>Linked by hand</h3>#{own.map { |id, why| "<div class=\"tie\"><span class=\"mono\">#{at[id] ? "<a href=\"##{at[id]}\">#{h(IOC.defang(*split(id)))}</a>" : h(IOC.defang(*split(id)))}</span>, #{h(calm(why))}</div>" }.join}" if own.any?
      out << link_table(r, at)
      out << '<p>Nobody knows anything about it. That can mean new, rare or wrong.</p>' if r.empty?
      (out << %(<p class="asked">#{h(asked(r))}. #{r.at.strftime('%B %-d, %Y, %-l:%M %p %Z')}.</p></article>)).compact.join("\n")
    end

    def themes(r)
      # What a hash could be instead is worth knowing, after everything that's really known.
      groups = facts(r).group_by { |f| [f.about, f.label != 'could also be' && THEMES.find { |_, list| list.include?(f.source) }&.first || 'More'] }
      order = THEMES.map(&:first) + ['More']
      groups.sort_by { |(about, name), _| [about ? 1 : 0, order.index(name)] }
    end

    def link_table(r, at)
      list = links(r).reject { |l| l.common && l.rel != 'written up here' }
      return if list.empty?

      told = Set.new
      rows = list.first(80).map do |l|
        page = at["#{l.type}:#{l.value}"]
        shown = if readable(l) then out_link(l.value, l.value)
                elsif page then "<a class=\"mono\" href=\"##{page}\">#{h(IOC.defang(l.type, l.value))}</a>"
                else h(IOC.defang(l.type, l.value))
                end
        means = Explain.link(l.rel)
        means = nil unless told.add?(means)
        "<tr><td class=\"mono#{' bad' if l.hot}\">#{shown}</td><td class=\"k\">#{h(IOC::KINDS[l.type])}</td><td>#{h([l.rel, calm(l.note.to_s)].reject(&:empty?).join(', '))}#{"<div class=\"means\">#{h(means)}</div>" if means}</td></tr>"
      end
      "<h3>What it leads to</h3><div class=\"scroll\"><table><tr><th>What</th><th>Kind</th><th>How</th></tr>#{rows.join}</table></div>#{"<p class=\"src\">And #{list.size - 80} more.</p>" if list.size > 80}"
    end

    # A link that can be clicked: only to where something was said, only over https.
    def out_link(url, words) = url.to_s.match?(%r{\Ahttps://[\w.-]+/}) ? %( <a href="#{h(url)}" rel="noreferrer noopener" target="_blank">#{h(words.strip)}</a>) : nil

    # ---- the case, for the window ----

    def case_page(kase)
      real = kase.reports.reject { |r| r.type == :paste }
      ties = Ties.find(real, kase.aligned)
      {
        name: kase.name, title: kase.about['title'], author: kase.about['author'], tlp: kase.about['tlp'], words: kase.about['words'], says: real.empty? ? [] : summary(kase, real, ties, me: 'You'), ties: ties_data(ties.first(30)), more_ties: [ties.size - 30, 0].max,
        asked: kase.asked.map { |a| a.merge('alignments' => (a['alignments'] || []).map { |x| x.merge('kept' => (kase.aligned[x['id']] || []).any? { |y| y['to'].casecmp?(x['to']) }) }, 'links' => (a['links'] || []).map { |x| x.merge('kept' => kase.drawn.any? { |d| [d['a'], d['b']].sort == [x['a'], x['b']].sort }) }) },
        rows: kase.tree.reject { |r, _| r.type == :paste }.map do |r, _|
          { id: r.id, type: r.type, kind: IOC::KINDS[r.type], group: Kinds.group(r.type), value: r.value, waiting: r.waiting, leads: r.leads.first(3).map(&:name), short: short(r), verdict: kase.verdict(r.id), aligned: (kase.aligned[r.id] || []).map { |a| a['to'] }, note: kase.text(r.id) && Text.fit(kase.text(r.id).tr("\n", ' '), 160) }
        end
      }
    end
  end
end
