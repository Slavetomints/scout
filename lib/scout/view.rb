# frozen_string_literal: true

require_relative 'tui'
require_relative 'case'
require_relative 'pages'
require_relative 'watch'
require_relative 'memory'

module Scout
  # The hunt on one screen. The trail is what's been looked at, the report is what's known
  # about the picked one, and enter on anything in it goes and looks at that too.
  class View
    # A line of the report: what it shows, and what picking it means.
    Row = Struct.new(:lines, :type, :value, :rel, :open, :copy, keyword_init: true) do
      def pickable? = !copy.nil?
    end

    HELP = [
      ['/', 'look something up (or just paste it, anything goes)'], ['enter', 'hunt what is picked, or everything marked'],
      ['space', 'mark it, to hunt several at once (a marks all)'], ['j k, arrows', 'up and down, g and G for the ends'],
      ['tab', 'between the trail and the report'], ['J K, [ ]', 'next and previous on the trail'], ['1 2 3 4', 'who, known, leads to, asked'],
      ['t', 'what everything on the trail has in common'], ['y, d', 'copy it, or copy it defanged'], ['o', 'open where that was said (never the thing itself)'],
      ['R', 'generate the report: a page for each, explained, and the graph'], ['v', 'the same, opened at the graph'], ['e', 'write the case as Markdown'], ['i', 'explain things, or just the facts'], ['w', 'keep an eye on it (scout check tells you what changed)'],
      ['V', 'your verdict: malicious, suspicious, benign, unknown, none'], ['A', 'align it with a crew or a cluster of your own: name, how sure, why'], ['N', 'your note on it, for the report'],
      ['r', 'ask everyone again'], ['x', 'take it off the trail'], ['m', 'how careful: all, quiet (no DNS), local (asks nobody)'], ['q', 'leave; the case is saved']
    ].freeze
    MODES = { 'all' => 'asking everyone', 'quiet' => 'quiet, no DNS', 'local' => 'local, asking nobody' }.freeze
    ORDER = %w[who known leads asked].freeze

    attr_reader :kase, :status, :typing, :picked, :focus

    def initialize(hunt, kase, fresh: nil, watch: Watch.new)
      @hunt = hunt
      @fresh = fresh || hunt
      @kase = kase
      @watch = watch
      @current = kase.reports.last&.id
      @focus = :report
      @pick = 0
      @top = 0
      @trail_top = 0
      @marks = {}
      @typing = kase.reports.empty? ? +'' : nil
      @status = hunt.config.problem
      @explain = true
      @memory = Memory.new(File.dirname(kase.path))
      @asked_for = :look
      @cache = nil
    end

    def run(first: [])
      Tui.open do |tui|
        first.each { |t, v| look(t, v) }
        saved = Time.now
        loop do
          tui.draw(render(*tui.size))
          tui.keys.each { |k| return @kase.save if press(k) == :quit }
          next if Time.now - saved < 2

          @kase.save
          saved = Time.now
        end
      ensure
        @kase.save
      end
    end

    def current = @kase[@current]

    # Goes and looks. Something already on the trail is just shown again.
    def look(type, value, from: nil, rel: nil, again: false)
      id = "#{type}:#{value}"
      unless @kase[id] && !again
        @kase.add((again ? @fresh : @hunt).start(type, value, from: from == id ? nil : from, rel: rel))
      end
      show(id)
    end

    def show(id)
      @current = id
      @pick = 0
      @top = 0
      @marks = {}
      @ties = false
      @typing = nil
      @cache = nil
    end

    # Whatever was typed or pasted: one thing gets hunted, a whole report becomes a list to
    # pick from.
    def take(text)
      one = IOC.identify(text)
      return look(*one) if one

      found = IOC.extract(text)
      return @status = "nothing in there scout knows. If you do, put the kind in front, like log_event:4624" if found.empty?
      return look(found[0].type, found[0].value) if found.one?

      stamp = Time.now.strftime('%-l:%M:%S %p')
      report = Report.new(:paste, "pasted at #{stamp}")
      report.threads = []
      report.add([Fact.new(label: 'found', value: found.group_by(&:type).map { |t, l| "#{l.size} #{IOC::KINDS[t]}" }.join(', '), source: 'your paste', tie: 0)], [],
                 found.map { |h| Link.new(type: h.type, value: h.value, rel: 'in the paste', source: 'your paste', tie: 0) })
      @kase.add(report)
      show(report.id)
      @status = "found #{found.size}: space marks, a marks all, enter hunts"
    end

    # ---- keys ----

    def press(key)
      return type_key(key) if @typing && !key.is_a?(Array)
      # Pasting into a note adds to the note; anywhere else it's something to look up.
      return @typing << key[1].gsub(/\s+/, ' ') && nil if @typing && @asked_for != :look

      @status = nil
      if @help
        @help = false
        return :quit if key == :interrupt

        return
      end
      return take(key[1]) && nil if key.is_a?(Array)

      case key
      when 'q', :interrupt then return :quit
      when '/', 'n' then ask(:look)
      when 'N' then ask(:note, current && @kase.text(current.id).to_s.tr("\n", ' ')) if own?
      when 'A' then ask(:align) if own?
      when 'V' then judge if own?
      when '?' then @help = true
      when :escape then @marks.any? ? @marks = {} : @ties = false
      when :tab, :backtab, 'h', 'l', :left, :right then switch(key)
      when :down, 'j' then move(1)
      when :up, 'k' then move(-1)
      when :pagedown then move(12)
      when :pageup then move(-12)
      when :home, 'g' then move(-100_000)
      when :end, 'G' then move(100_000)
      when 'J', ']' then step(1)
      when 'K', '[' then step(-1)
      when '1'..'4' then section(key.to_i - 1)
      when :enter then go
      when ' ' then mark
      when 'a' then mark_all
      when 'y' then copy(false)
      when 'd' then copy(true)
      when 'o' then open_source
      when 't'
        @ties = !@ties
        @pick = @top = 0
      when 'R' then report_out('')
      when 'v' then report_out('#graph')
      when 'i'
        @explain = !@explain
        @cache = nil
        @status = @explain ? 'explaining things' : 'just the facts'
      when 'e' then export
      when 'w' then watch
      when 'r' then look(current.type, current.value, again: true) if current && current.type != :paste
      when 'x' then drop
      when 'm' then careful
      end
      nil
    end

    def type_key(key)
      case key
      when :interrupt then return :quit
      when :escape
        @typing = nil
        @asked_for = :look
      when :enter
        text = @typing
        @typing = nil
        answer(text)
      when :backspace then @typing = @typing[0...-1]
      when String then @typing << key if key.match?(/[[:print:]]/)
      end
      nil
    end

    # ---- your own words ----

    ASKS = { look: 'look up', note: 'note', align: 'align with' }.freeze

    def ask(what, text = '')
      @asked_for = what
      @typing = +(text || '')
    end

    def answer(text)
      what, @asked_for = @asked_for, :look
      case what
      when :note then own('noted') { @kase.note(current.id, text: text) }
      when :align then text.strip.empty? ? nil : align(text)
      else take(text) unless text.strip.empty?
      end
    end

    def own? = current && current.type != :paste || (@status = 'pick something on the trail first') && false

    def own(said)
      yield
      @kase.save
      @cache = nil
      @status = said
    rescue ArgumentError => e
      @status = e.message
    end

    # "Lazarus Group, high, same panel kit": who, how sure, why. Only who is needed.
    def align(text)
      to, sure, why = text.split(',', 3).map(&:strip)
      sure, why = 'low', [sure, why].compact.join(', ') unless sure.nil? || Case::SURE.include?(sure.downcase)
      own("aligned with #{to}, #{(sure || 'low').downcase} confidence") { @kase.align(current.id, to, sure: (sure || 'low').downcase, why: why.to_s) }
    end

    def judge
      now = [nil, *Case::VERDICTS]
      nxt = now[(now.index(@kase.verdict(current.id)) + 1) % now.size]
      own(nxt ? "your verdict: #{nxt}" : 'no verdict') { @kase.note(current.id, verdict: nxt || 'none') }
    end

    def switch(key)
      @focus = case key
               when 'h', :left then :trail
               when 'l', :right then :report
               else @focus == :trail ? :report : :trail
               end
    end

    def move(by)
      return step(by) if @focus == :trail && !@ties

      ids = @ties ? (0...ties.size).to_a : picks
      @pick = (@pick + by).clamp(0, [ids.size - 1, 0].max)
    end

    def step(by)
      list = @kase.tree.map { |r, _| r.id }
      return if list.empty?

      at = ((list.index(@current) || 0) + by).clamp(0, list.size - 1)
      show(list[at]) unless list[at] == @current
    end

    def section(num)
      at = 0
      rows.each do |r|
        return @pick = [at, [picks.size - 1, 0].max].min if r.rel == :"head_#{ORDER[num]}"

        at += 1 if r.pickable?
      end
    end

    def go
      if @focus == :trail then return @focus = :report
      elsif @ties then return from_tie
      end
      list = @marks.any? ? rows.select { |r| @marks["#{r.type}:#{r.value}"] } : [row].compact.select(&:type)
      return @status = 'nothing to hunt there' if list.empty?
      return @status = "that's #{list.size}; 40 at a time is as much as the free services take" if list.size > 40

      from = @current
      list.each { |r| look(r.type, r.value, from: from, rel: r.rel) }
      return unless list.size > 1

      show(from)
      @status = "hunting #{list.size}; J and K go through them, t shows what they share"
    end

    def from_tie
      t = ties[@pick]
      return unless t

      t.type && !@kase["#{t.type}:#{t.value}"] ? look(t.type, t.value, from: t.how.keys.first, rel: t.how.values.first) : show(t.type ? "#{t.type}:#{t.value}" : t.how.keys.first)
    end

    def mark
      return unless (r = row)&.type

      id = "#{r.type}:#{r.value}"
      @marks[id] ? @marks.delete(id) : @marks[id] = true
      move(1)
    end

    def mark_all
      all = rows.select { |r| r.pickable? && r.type }.to_h { |r| ["#{r.type}:#{r.value}", true] }
      @marks = @marks.size == all.size ? {} : all
    end

    def copy(defanged)
      return @status = 'nothing to copy' unless (text = @marks.any? ? marked(defanged) : picked_text(defanged))

      @status = Clipboard.copy(text) ? "copied #{Text.fit(text.lines.size > 1 ? "#{text.lines.size} lines" : text, 60)}" : 'no clipboard tool (wl-copy, xclip) here'
    end

    def marked(defanged)
      rows.select { |r| @marks["#{r.type}:#{r.value}"] }.map { |r| defanged ? IOC.defang(r.type, r.value) : r.value }.uniq.join("\n")
    end

    def picked_text(defanged)
      if @focus == :trail || row.nil? then current && (defanged ? IOC.defang(current.type, current.value) : current.value)
      else defanged && row.type ? IOC.defang(row.type, row.value) : row.copy
      end
    end

    # Opens what somebody wrote about it. The indicator itself is never opened, whatever it is.
    def open_source
      url = row&.open
      return @status = 'no page to open for that one' unless url

      browse(url)
      @status = "opened #{Text.fit(url, 70)}"
    end

    def browse(url)
      Process.detach(spawn('xdg-open', url, in: File::NULL, out: File::NULL, err: File::NULL, pgroup: true))
    rescue SystemCallError
      @status = 'no xdg-open here'
    end

    def report_out(page)
      return @status = 'look something up first' if @kase.reports.none? { |r| r.type != :paste }

      path = Write.save(@kase, 'html', Write.report(@kase, explain: @explain))
      @status = "opened #{home(path)}"
      browse("file://#{path.gsub(/[^\w\/.-]/) { |c| CGI.escape(c).gsub('+', '%20') }}#{page}")
    end

    def export
      return @status = 'nothing on the trail yet' if @kase.reports.empty?

      @status = "wrote #{home(Write.save(@kase, 'md', Write.markdown(@kase)))}"
    end

    def home(path) = path.sub(/\A#{Regexp.escape(Dir.home)}(?=\/)/, '~')

    def watch
      return unless (r = current)
      return @status = 'wait for the answers first' if r.busy?
      return @status = "can't watch a paste, pick one of them" if r.type == :paste

      if @watch.on?(r.id)
        @watch.remove(r.id)
        @status = 'not watching it anymore'
      else
        @watch.add(r)
        @status = 'watching it; `scout check` says what changed, `scout timer on` does that for you'
      end
    end

    def drop
      return unless @current

      @step = @kase.tree.map { |r, _| r.id }
      at = @step.index(@current) || 0
      @kase.remove(@current)
      left = @step - [@current]
      show(left[[at, left.size - 1].min]) if left.any?
      @current = nil if left.empty?
      @typing = +'' if left.empty?
    end

    def careful
      modes = Config::MODES
      @hunt.config.mode = modes[(modes.index(@hunt.config.mode) + 1) % modes.size]
      @status = { 'all' => 'asking everyone', 'quiet' => 'quiet: no DNS, so nothing reaches their name servers', 'local' => 'local: only the lists on this machine, nobody is asked' }[@hunt.config.mode]
    end

    # ---- what's on screen ----

    def ties
      key = @kase.reports.map { |r| [r.id, r.changes] }
      return @tie_list if @tie_key == key

      @tie_key = key
      @tie_list = @kase.ties
    end

    def render(cols, rows_high, now: Time.now)
      return [Text.fit('a bit bigger, please', cols)] if cols < 44 || rows_high < 12

      @width = nil
      high = rows_high - 3
      body = if @help then help(cols, high)
             elsif @ties then ties_box(cols, high)
             elsif @kase.reports.empty? then welcome(cols, high)
             elsif cols >= 96 then trail(30, high).zip(report(cols - 30, high)).map(&:join)
             else @focus == :trail ? trail(cols, high) : report(cols, high)
             end
      [header(cols, now), prompt(cols), *body, footer(cols)]
    end

    def header(cols, _now)
      waiting = @kase.reports.sum(&:waiting)
      right = [waiting.positive? ? "waiting on #{waiting}" : nil, MODES[@hunt.config.mode]].compact.join('   ')
      left = "  #{@kase.name}"
      gap = cols - 7 - Text.width(left) - Text.width(right)
      left = Text.fit(left, [cols - 8 - Text.width(right), 0].max) if gap < 1
      gap = cols - 7 - Text.width(left) - Text.width(right)
      " #{Style.paint('scout', :pink, bold: true)}#{Style.paint(left, :dim)}#{' ' * [gap, 0].max}#{Style.paint(right, waiting.positive? ? :gold : :dim)} "
    end

    def prompt(cols)
      if @typing
        kind = @typing.strip.empty? || @asked_for != :look ? nil : IOC.identify(@typing)&.first
        name = ASKS[@asked_for]
        tag = kind ? IOC::KINDS[kind] : @asked_for == :align ? 'name, how sure, why' : ''
        room = cols - 4 - name.length - Text.width(tag)
        text = @typing.length > room - 1 ? @typing[-(room - 1)..] : @typing
        return " #{Style.paint(name, :pink, bold: true)} #{Text.pad("#{text}█", room)} #{Style.paint(tag, :purple)} "
      end
      Style.paint(Text.pad(" / looks something up#{current ? '' : ', or paste anything'}", cols), :faint)
    end

    def footer(cols)
      hint = @ties ? 'enter hunt it   t back   ? help' : 'enter hunt   space mark   t in common   R report   v graph   i explain   y copy   w watch   m careful   ? help   q quit'
      hint = "enter to #{{ look: 'look', note: 'keep it', align: 'align it' }[@asked_for]}, esc to leave it" if @typing
      Style.paint(Text.pad(" #{@status || hint}", cols), @status ? :gold : :dim)
    end

    def welcome(cols, high)
      lines = ['', 'Give it anything:', '', 'a domain, a URL, an IP, a network, an ASN, an onion site', 'an email, a MAC address, a file name, any hash', 'a wallet or a transaction', 'a CVE, a technique, the name of a crew or a family',
               'a command, a registry key, a mutex, a package, an app, a phone', "and #{IOC::KINDS.size - 32} other kinds, or say which: mutex:Global\\foo", '',
               'Defanged is fine. A whole report pasted in is fine too.', '', 'It never touches the thing itself, it asks people who already know.']
      Box.draw('What are we looking for', lines.map { |l| Style.paint(Text.pad("  #{l}", cols - 2), l.start_with?('a') ? :purple : :text) }, cols, high, focused: true)
    end

    def help(cols, high)
      wide = HELP.map { |k, _| Text.width(k) }.max
      Box.draw('Keys', HELP.map { |k, w| " #{Style.paint(Text.pad(k, wide), :pink)}  #{Text.pad(w, cols - wide - 5)}" }, cols, high, focused: true)
    end

    def trail(cols, high)
      list = @kase.tree
      at = list.index { |r, _| r.id == @current } || 0
      room = high - 2
      @trail_top = @trail_top.clamp([at - room + 1, 0].max, at)
      body = list[@trail_top, room].map do |r, depth|
        on = r.id == @current
        mark = r.busy? ? "…" : r.leads.any? { |l| l.score >= 4 } ? "•" : ' '
        dent = '  ' * [depth, 5].min
        tail = @watch.on?(r.id) ? ' w' : ''
        Style.paint(mark, r.busy? ? :gold : :pink, bold: true, bg: on ? Style::PICKED : nil) +
          Style.paint(Text.pad("#{dent}#{middle(r.value, cols - 3 - dent.length - tail.length)}#{tail}", cols - 3), r.type == :paste ? :dim : :text, bold: on, bg: on ? Style::PICKED : nil)
      end
      Box.draw('Trail', body, cols, high, focused: @focus == :trail, right: list.size > room ? "#{at + 1}/#{list.size}" : '')
    end

    # Long hashes and hosts are told apart by both ends.
    def middle(str, cols)
      return str if Text.width(str) <= cols || cols < 8

      keep = cols - 1
      "#{str[0, (keep + 1) / 2]}…#{str[-(keep / 2)..]}"
    end

    def report(cols, high)
      r = current or return Box.draw('', [], cols, high)
      @width = cols - 2
      list = rows
      @pick = @pick.clamp(0, [picks.size - 1, 0].max)
      flat = []
      nth = -1
      list.each do |row|
        nth += 1 if row.pickable?
        row.lines.each { |l| flat << [l, row.pickable? && nth == @pick] }
      end
      room = high - 2
      first = flat.index { |_, on| on } || 0
      last = flat.rindex { |_, on| on } || 0
      # A heading right above the picked line stays in view with it.
      @top = [first - 2, 0].max if first - 2 < @top
      @top = last - room + 1 if last >= @top + room
      @top = @top.clamp(0, [flat.size - room, 0].max)
      body = flat[@top, room].map { |parts, on| line(parts, on && @focus == :report) }
      kind = r.type == :paste ? 'from a paste' : IOC::KINDS[r.type]
      right = r.busy? ? "waiting on #{r.waiting}" : @marks.any? ? "#{@marks.size} marked" : kind
      Box.draw(r.value, body, cols, high, focused: @focus == :report, right: right)
    end

    # parts: [text, color, bold] pieces that add up to the full width.
    def line(parts, on)
      parts.map { |text, color, bold| Style.paint(text, color, bold: bold || false, bg: on ? Style::PICKED : nil) }.join
    end

    def row = rows.select(&:pickable?)[@pick]
    def picks = rows.each_index.select { |i| rows[i].pickable? }

    def rows
      r = current or return []
      key = [r.id, r.changes, @width, @marks.keys, @explain, @kase.notes[r.id], @kase.aligned[r.id]]
      return @cache[1] if @cache && @cache[0] == key

      @cache = [key, build(r, @width || 80)]
      @cache[1]
    end

    def build(r, w)
      out = []
      Text.wrap(Explain.kind(r.type), w - 4).each { |l| out << Row.new(lines: [[[Text.pad("  #{l}", w), :dim]]]) } if @explain && r.type != :paste
      head = ->(name, title) { out << Row.new(lines: [[[Text.pad('', w)]], [[Text.pad(" #{title}", w), :purple, true]]], rel: :"head_#{name}") }
      own_rows(r, w, head, out)
      if r.leads.any?
        head['who', 'Who people say it is']
        r.leads.each do |l|
          name = Text.fit(l.name, w / 3)
          out << Row.new(lines: [[["  #{name}", :pink, true], [Text.pad("  #{l.why} (#{l.source})", w - 2 - Text.width(name)), :dim]]],
                         type: l.kind == :sanction ? nil : :name, value: l.name, rel: "named by #{l.source}", open: l.link, copy: l.name)
        end
      end
      fact_rows(r, w, head, out)
      link_rows(r, w, head, out)
      out << Row.new(lines: [[[Text.pad('', w)]], [[Text.pad(r.busy? ? ' Waiting for the first answer.' : ' Nobody knows anything about it.', w), :dim]]]) if r.empty?
      asked_rows(r, w, head, out)
      out
    end

    # What you said about it, here and in your other cases.
    def own_rows(r, w, head, out)
      seen = Write.seen_lines(@memory.seen(r.id, except: @kase.name).first(5))
      mine = [(v = @kase.verdict(r.id)) && v.capitalize, *(@kase.aligned[r.id] || []).map { |a| "Aligned with #{a['to']}, #{a['sure']} confidence#{". #{a['why'].tr("\n", ' ')}" unless a['why'].to_s.empty?}" }, @kase.text(r.id)&.tr("\n", ' ')].compact
      { 'You have seen this before' => seen, 'Your take' => mine }.each do |title, lines|
        next if lines.empty?

        head['mine', title]
        lines.each { |l| out << Row.new(lines: Text.wrap(l, w - 4).map { |x| [[Text.pad("  #{x}", w), :text]] }, copy: l) }
      end
    end

    def fact_rows(r, w, head, out)
      wide = [r.facts.map { |f| Text.width(f.label) }.max.to_i, 20].min
      about = :none
      before = nil
      side = w >= 84 ? 19 : 0
      Write.facts(r).each do |f|
        if f.about != about
          head['known', f.about ? "About #{f.about}" : 'What is known']
          about = f.about
          before = nil
        end
        # The same label again reads better as a list.
        label = before == [f.label, f.source] ? '' : f.label
        before = [f.label, f.source]
        room = w - wide - 5 - side
        lines = Text.wrap(f.value, room).first(6).each_with_index.map do |l, i|
          [["  #{Text.pad(i.zero? ? label : '', wide)}  ", :dim], [Text.pad(l, room + 1), Write::TONES[f.tone]], [side.zero? ? '' : Text.pad(i.zero? && !label.empty? ? f.source : '', side), :faint]]
        end
        if @explain && !label.empty? && (means = Explain.fact(f.label))
          Text.wrap(means, room).each { |l| lines << [["  #{Text.pad('', wide)}  ", :dim], [Text.pad(l, room + 1 + side), :dim]] }
        end
        url = f.value[%r{\Ahttps://web\.archive\.org/\S+\z}]
        out << Row.new(lines: lines, copy: f.value, open: url, rel: f.label)
      end
    end

    def link_rows(r, w, head, out)
      list = Write.links(r)
      return if list.empty?

      head['leads', "What it leads to (#{list.size})"]
      list.each do |l|
        id = "#{l.type}:#{l.value}"
        note = [l.rel, l.note].reject { |x| x.to_s.empty? }.join(', ')
        room = [w * 11 / 20, Text.width(l.value)].min
        done = @kase[id] && l.type != :paste
        out << Row.new(lines: [[[@marks[id] ? ' + ' : done ? " ✓ " : '   ', :pink, true], [Text.pad(middle(l.value, room), room), l.hot ? :red : l.common ? :dim : :blue], [Text.pad("  #{note}", w - 3 - room), :dim]]],
                       type: l.type, value: l.value, rel: l.rel, copy: l.value, open: written(l))
      end
    end

    # Only somebody's write-up, or a search for it, can be opened.
    def written(link)
      Write.readable(link)
    end

    def asked_rows(r, w, head, out)
      return if r.asked.empty?

      head['asked', 'Where it looked']
      Text.wrap(Write.asked(r), w - 4).each { |l| out << Row.new(lines: [[[Text.pad("  #{l}", w), :dim]]]) }
    end

    def ties_box(cols, high)
      list = ties
      w = cols - 2
      if list.empty?
        why = @kase.reports.size < 2 ? 'Hunt at least two things and this shows what they share.' : "Nothing in common that scout can see. That isn't proof there's nothing."
        return Box.draw('In common', [Text.pad('', w), Text.pad("  #{why}", w)], cols, high, focused: true)
      end
      @pick = @pick.clamp(0, list.size - 1)
      flat = list.each_with_index.flat_map do |t, i|
        color = { 'strong' => :pink, 'some' => :gold, 'weak' => :dim }[t.strength]
        top = [["  #{t.strength.ljust(8)}", color, true], [Text.pad("#{t.what}: #{t.value}", w - 10), t.strength == 'weak' ? :dim : :text]]
        [[top, i == @pick]] + t.how.first(6).map { |id, how| [[[Text.pad("            #{middle(id.split(':', 2).last, w / 2)}  #{how}", w), :dim]], i == @pick] }
      end
      room = high - 2
      first = flat.index { |_, on| on }
      last = flat.rindex { |_, on| on }
      @top = first if first < @top
      @top = last - room + 1 if last >= @top + room
      @top = @top.clamp(0, [flat.size - room, 0].max)
      Box.draw('In common', flat[@top, room].map { |parts, on| line(parts, on) }, cols, high, focused: true, right: "#{@pick + 1}/#{list.size}")
    end
  end
end
