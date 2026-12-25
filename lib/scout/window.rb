# frozen_string_literal: true

require 'json'
require 'securerandom'
require 'socket'
require_relative 'hunt'
require_relative 'case'
require_relative 'watch'
require_relative 'pages'
require_relative 'explain'
require_relative 'export'
require_relative 'files'
require_relative 'investigator'
require_relative 'memory'
require_relative 'tui'

module Scout
  # scout in a window of its own: a page served to this machine only, by this program, for as
  # long as the window is open. Every request has to carry a key made for this one run, so
  # nothing else in your browser can ask it anything.
  class Window
    TYPES = { 'json' => 'application/json', 'html' => 'text/html' }.freeze
    BODY_LIMIT = 4 * 1024 * 1024
    # These take a file as it is, with everything else in the address.
    RAW = { 'drop' => Files::LIMIT, 'picture' => 30 * 1024 * 1024 }.freeze
    IDLE = 240

    attr_reader :key, :port, :kase

    def initialize(hunt, fresh, kase, watch: Watch.new)
      @hunt = hunt
      @fresh = fresh
      @kase = kase
      @watch = watch
      @memory = Memory.new(File.dirname(kase.path))
      @key = SecureRandom.urlsafe_base64(24)
      @lock = Mutex.new
      @seen = Time.now
      @first = nil
      @edits = 0 # goes up with every change that isn't a lookup, so the page knows to look again
    end

    # Opens the window and stays until it's closed.
    def run(first: [])
      thread = listen
      @first = first.map { |t, v| look(t, v) }.first
      # The key goes after the #, which a browser never sends anywhere.
      url = "http://127.0.0.1:#{@port}/##{@key}"
      wait(open_window(url), url)
    rescue Interrupt
      nil
    ensure
      @kase.save
      thread&.kill
      @server&.close
    end

    def listen
      Thread.new { @crews = @hunt.lists.entries.select { |e| e.kind == :crew }.map(&:name).uniq.sort rescue [] }
      @server = TCPServer.new('127.0.0.1', 0)
      @port = @server.addr[1]
      Thread.new { serve }
    end

    # Chromium and its relatives can show a page as its own window; anything else gets a tab.
    def open_window(url)
      app = %w[chromium chromium-browser google-chrome-stable google-chrome brave vivaldi-stable microsoft-edge-stable].find { |c| ENV['PATH'].to_s.split(':').any? { |d| File.executable?(File.join(d, c)) } }
      home = File.join(Fetch.default_dir, 'window')
      cmd = app ? [app, "--app=#{url}", '--class=scout', '--name=scout', "--user-data-dir=#{home}", '--no-first-run', '--no-default-browser-check', '--window-size=1360,860'] : ['xdg-open', url]
      pid = spawn(*cmd, in: File::NULL, out: File::NULL, err: File::NULL)
      app ? pid : (Process.detach(pid) && nil)
    rescue SystemCallError
      nil
    end

    def wait(pid, url)
      if pid
        started = Time.now
        Process.wait(pid)
        return if Time.now - started > 3
      end
      # A tab can't say it was closed, so it's gone once it has stopped asking for a while.
      puts "scout is open at #{url}\nctrl-c closes it"
      sleep 2 until Time.now - @seen > IDLE
    end

    def serve
      loop do
        client = @server.accept
        Thread.new(client) do |c|
          answer(c)
        rescue SystemCallError, IOError
          nil
        ensure
          c.close
        end
      end
    end

    # ---- one request ----

    def answer(io)
      line = io.gets("\n", 8192).to_s
      verb, target, = line.split(' ')
      head = {}
      while (l = io.gets("\n", 8192)) && l != "\r\n"
        k, v = l.split(':', 2)
        head[k.downcase] = v.to_s.strip
        return if head.size > 60
      end
      size = head['content-length'].to_i
      return send_out(io, 413, 'json', '{"error":"that is too big"}') if size > (RAW[target.to_s[%r{\A/api/(\w+)}, 1]] || BODY_LIMIT)
      # Nobody without the key gets to send a file at all.
      return send_out(io, 403, 'json', '{}') if size > BODY_LIMIT && !same?(head['x-scout-key'].to_s, @key)

      status, type, body = route(verb, target.to_s, head, size.positive? ? io.read(size) : '')
      send_out(io, status, type, body)
    end

    def send_out(io, status, type, body)
      # Only the page's own script may run, whatever anybody put in a page title.
      io.write("HTTP/1.1 #{status} #{status == 200 ? 'OK' : 'No'}\r\nContent-Type: #{TYPES[type]}; charset=utf-8\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\nCache-Control: no-store\r\n" \
               "X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nCross-Origin-Resource-Policy: same-origin\r\n" \
               "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-#{nonce}'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n\r\n")
      io.write(body)
    end

    # Pages hold nothing private; everything under /api needs the key.
    def route(verb, target, head, body)
      return [403, 'json', '{}'] unless ["127.0.0.1:#{@port}", "localhost:#{@port}"].include?(head['host'])

      path, query = target.split('?', 2)
      return [200, 'html', Write.template('app.html').sub('{{NONCE}}', nonce).sub('{{KINDS}}', IOC::KINDS.size.to_s).sub('{{ICON}}', icon)] if verb == 'GET' && path == '/'
      return [404, 'json', '{}'] unless path.to_s.start_with?('/api/')
      return ai_door(head, body) if verb == 'POST' && path == '/api/ai'
      return [403, 'json', '{}'] unless same?(head['x-scout-key'].to_s, @key)

      @seen = Time.now
      name = path.delete_prefix('/api/')
      args = if verb == 'POST' && !RAW[name] then JSON.parse(body.empty? ? '{}' : body)
             else URI.decode_www_form(query.to_s).to_h.merge(RAW[name] ? { 'body' => body } : {})
             end
      allowed = verb == 'POST' ? POSTS : GETS
      return [404, 'json', '{}'] unless allowed.include?(name) && args.is_a?(Hash)

      out = @lock.synchronize { send(:"api_#{name}", args) }
      [200, 'json', JSON.generate(out)]
    rescue JSON::ParserError, ArgumentError, Fetch::Failed, SystemCallError => e
      [400, 'json', JSON.generate(error: Text.clean(e.message))]
    end

    # The AI's way in: its own key, good only for its desk and only while it's working. It runs
    # outside the lock, since a lookup can take a minute and the window shouldn't wait for it.
    def ai_door(head, body)
      ai = @ai
      return [403, 'json', '{}'] unless ai&.running? && same?(head['x-scout-key'].to_s, ai.key)

      @seen = Time.now
      m = JSON.parse(body)
      return [200, 'json', JSON.generate(tools: ai.desk.tools)] if m['list']

      answer, wrong = ai.desk.call(m['tool'].to_s, m['args'])
      [200, 'json', JSON.generate(answer: answer, wrong: wrong)]
    end

    def icon = "data:image/svg+xml;base64,#{[File.binread(File.join(Write::SHARE, 'scout.svg'))].pack('m0')}"
    def nonce = @nonce ||= SecureRandom.hex(16)

    def same?(one, two) = one.bytesize == two.bytesize && one.bytes.zip(two.bytes).inject(0) { |a, (x, y)| a | (x ^ y) }.zero?

    GETS = %w[state thing cases graph case_page timeline news names].freeze
    POSTS = %w[guess look again remove watch mode case report open copy explain note about align unalign draw erase arrange rename delete drop picture check investigate stop keep forget].freeze

    # ---- what the page can ask for ----

    def api_state(_)
      list = @kase.tree.map do |r, depth|
        { id: r.id, type: r.type, kind: IOC::KINDS[r.type] || 'pasted text', group: Kinds.group(r.type), value: r.value, depth: depth, waiting: r.waiting, changes: r.changes,
          lead: @kase.aligned.dig(r.id, -1, 'to') || r.leads.first&.name, verdict: @kase.verdict(r.id), noted: !@kase.notes[r.id].nil? || @kase.aligned.key?(r.id), watched: @watch.on?(r.id) }
      end
      { case: @kase.name, title: @kase.title, tlp: @kase.about['tlp'], edits: @edits, checking: @checking, mode: @hunt.config.mode, problem: @hunt.config.problem, first: @first, explain: explain?, ai: ai_now, things: list }
    end

    # Whether to explain things is remembered from one window to the next.
    def switch = File.join(Config.data_dir, 'brief')
    def explain? = !File.exist?(switch)

    def api_explain(args)
      FileUtils.mkdir_p(File.dirname(switch), mode: 0o700)
      args['on'] ? FileUtils.rm_f(switch) : FileUtils.touch(switch)
      {}
    end

    def api_guess(args)
      one = IOC.identify(args['text'].to_s)
      { kind: one ? IOC::KINDS[one[0]] : IOC.extract(args['text'].to_s).then { |l| l.any? ? "#{l.size} in there" : '' } }
    end

    # ---- the investigator ----

    def ai_now
      return { can: Investigator.here?(@hunt.config.ai['command'].to_s.split[0]), model: @hunt.config.ai['model'], lookups: @hunt.config.ai['lookups'] } unless @ai

      { can: true, model: @ai.model || @hunt.config.ai['model'], lookups: @hunt.config.ai['lookups'], state: @ai.state, problem: @ai.problem, question: @ai.question, case: @ai_case.name, left: @ai.desk.left, cost: @ai.cost,
        since: (Time.now - @ai.started).to_i, steps: @ai.desk.steps.last(40).map { |s| s.slice(:kind, :says, :ids) } }
    end

    def investigate(question: '', limit: nil, notes: false, sure: false, &told)
      raise ArgumentError, "it's still working on the last question" if @ai&.running?

      kase = @kase
      look = lambda do |type, value, from, rel|
        @lock.synchronize { look(type, value, from: from, rel: rel, kase: kase) }
        kase["#{type}:#{value}"]
      end
      changed = lambda do
        @edits += 1
        told&.call
      end
      @ai_case = kase
      @ai = Investigator.new(kase, config: @hunt.config, look: look, question: question, limit: limit, notes: notes, sure: sure, memory: @memory, guard: ->(&b) { @lock.synchronize(&b) }, &changed)
      @ai.start(command: [RbConfig.ruby, File.expand_path('../../bin/scout', __dir__), 'mcp'], env: { SCOUT_WINDOW: "http://127.0.0.1:#{@port}", SCOUT_KEY: @ai.key })
      # Findings are kept the moment they're in, whichever case is open by then.
      Thread.new(@ai) do |ai|
        ai.wait
        next unless ai.desk.findings

        @lock.synchronize do
          kase.keep_findings(ai.record.merge('cost' => ai.cost).compact)
          kase.save
        end
        changed.call
      end
      @ai
    end

    def api_investigate(args)
      investigate(question: args['question'].to_s, limit: args['lookups'], notes: args['notes'] == true, sure: args['sure'] == true)
      {}
    end

    def api_stop(_)
      @ai&.stop
      {}
    end

    # Makes one of its suggestions yours, marked with where it came from.
    def api_keep(args)
      found = @kase.asked.find { |a| a['at'] == args['at'] } or raise ArgumentError, 'those findings are gone'
      one = (found[args['what'] == 'link' ? 'links' : 'alignments'] || [])[args['n'].to_i] or raise ArgumentError, 'no such suggestion'
      edit { args['what'] == 'link' ? @kase.draw(one['a'], one['b'], one['why'], by: 'claude') : @kase.align(one['id'], one['to'], sure: one['sure'], why: one['why'], by: 'claude') }
    end

    def api_forget(args) = edit { @kase.drop_findings(args['at'].to_s) }

    # Typed or pasted: one thing gets looked up, a whole text becomes a list to pick from.
    def api_look(args)
      return look_all(args['things'], args['from']) if args['things'].is_a?(Array)

      text = args['text'].to_s
      return { id: look(*type_and_value(text), from: args['from'], rel: args['rel']) } if args['exact']

      one = IOC.identify(text)
      return { id: look(*one, from: args['from'], rel: args['rel']) } if one

      found(IOC.extract(text), 'the paste', "don't know what that is. If you do, put the kind in front, like log_event:4624")
    end

    # One hit is looked up, several become a list to pick from.
    def found(hits, where, none, names = {})
      raise ArgumentError, none if hits.empty?
      return { id: look(hits[0].type, hits[0].value) } if hits.one?

      pasted = where == 'the paste'
      r = Report.new(:paste, "#{pasted ? 'pasted' : where} at #{Time.now.strftime('%-l:%M:%S %p')}")
      r.threads = []
      r.add([Fact.new(label: 'found', value: hits.group_by(&:type).map { |t, l| "#{l.size} #{IOC::KINDS[t]}" }.join(', '), source: pasted ? 'your paste' : 'your file', tie: 0)], [],
            hits.map { |x| Link.new(type: x.type, value: x.value, rel: "in #{pasted ? where : 'the file'}", source: pasted ? 'your paste' : 'your file', note: names[x.value], tie: 0) })
      @kase.add(r)
      @kase.save
      { id: r.id, found: hits.size }
    end

    # A file dropped on the window. It's read here and goes nowhere; a program is only hashed.
    def api_drop(args)
      name = Text.clean(args['name'])[0, 60]
      read = Files.read(name, args['body'])
      hits = Files.hits(read)
      # A sample's three hashes are one file, so the best one is looked up.
      out = read.prints && read.text.nil? ? { id: look(*read.prints[0]) } : found(hits, name.empty? ? 'dropped' : name, "found nothing to look up in that (#{read.what})", (read.prints || []).to_h { |_, v, as| [v, as && "attached as #{as}"] })
      out.merge(what: read.what)
    end

    def type_and_value(id)
      type, value = id.split(':', 2)
      raise ArgumentError, "don't know that kind" unless IOC::KINDS.key?(type.to_sym) && value

      [type.to_sym, value]
    end

    def look_all(things, from)
      raise ArgumentError, "that's #{things.size}; 40 at a time is as much as the free services take" if things.size > 40

      { ids: things.map { |t| look(*type_and_value(t['id'].to_s), from: from, rel: t['rel']) } }
    end

    def look(type, value, from: nil, rel: nil, again: false, kase: @kase)
      id = "#{type}:#{value}"
      # The case it belongs to gets the answer, even if another one is open by then.
      kase.add((again ? @fresh : @hunt).start(type, value, from: from == id ? nil : from, rel: rel)) if again || !kase[id]
      Thread.new { kase[id]&.threads&.each(&:join) && @lock.synchronize { kase.save } }
      id
    end

    def api_thing(args)
      r = @kase[args['id'].to_s] or raise ArgumentError, 'not in this case'
      seen = @memory.seen(r.id, except: @kase.name).first(12).map { |s| { case: s.case_name, title: s.title, at: s.at && Time.iso8601(s.at).strftime('%b %-d, %Y'), how: s.how, verdict: s.verdict, note: s.note, aligned: s.aligned } }
      under = r.type == :name ? [*@kase.aligned.flat_map { |id, l| l.select { |a| a['to'].casecmp?(r.value) }.map { |a| [nil, id, a] } }, *@memory.under(r.value, except: @kase.name)] : []
      Write.page(r, @kase).merge(watched: @watch.on?(r.id), verdict: @kase.verdict(r.id), note: @kase.text(r.id), aligned: @kase.aligned[r.id] || [], seen: seen,
                                 drawn: @kase.drawn.select { |d| [d['a'], d['b']].include?(r.id) }.map { |d| { id: d['a'] == r.id ? d['b'] : d['a'], why: d['why'] } },
                                 under: under.first(200).map { |c, id, a| { case: c, id: id, kind: IOC::KINDS[id.split(':').first.to_sym], value: id.split(':', 2).last, sure: a['sure'], why: a['why'] } })
    end

    def api_again(args)
      r = @kase[args['id'].to_s] or raise ArgumentError, 'not in this case'
      { id: r.type == :paste ? r.id : look(r.type, r.value, again: true) }
    end

    def api_remove(args)
      @kase.remove(args['id'].to_s)
      @kase.save
      {}
    end

    def api_watch(args)
      r = @kase[args['id'].to_s] or raise ArgumentError, 'not in this case'
      raise ArgumentError, 'wait for the answers first' if r.busy?

      @watch.on?(r.id) ? @watch.remove(r.id) : @watch.add(r)
      { watched: @watch.on?(r.id) }
    end

    def api_mode(args)
      @hunt.config.mode = args['mode'] if Config::MODES.include?(args['mode'])
      { mode: @hunt.config.mode }
    end

    # Every case lives beside the one that's open.
    def dir = File.dirname(@kase.path)

    def api_cases(_) = { cases: Case.all(dir).map { |n, at, c, title| { name: n, title: title, at: at.strftime('%b %-d, %Y'), size: c } } }

    def api_case(args)
      @kase.save
      @kase = Case.new(args['name'].to_s, dir: dir)
      { case: @kase.name }
    end

    def api_graph(args) = Write.graph(@kase, per: args['per'].to_i.clamp(4, 40))
    def api_case_page(_) = Write.case_page(@kase)
    def api_timeline(_) = Write.when(@kase.tree.map(&:first).reject { |r| r.type == :paste })

    # ---- your own words ----

    # Saves right away: a note isn't something to lose.
    def edit
      yield
      @edits += 1
      @kase.save
      {}
    end

    def api_note(args) = edit { @kase.note(args['id'].to_s, text: args['text'], verdict: args['verdict']) }
    def api_about(args) = edit { @kase.describe(**args.slice(*Case::ABOUT).transform_keys(&:to_sym)) }
    def api_align(args) = edit { @kase.align(args['id'].to_s, args['to'], sure: args['sure'].to_s, why: args['why']) }
    def api_unalign(args) = edit { @kase.unalign(args['id'].to_s, args['to']) }
    def api_erase(args) = edit { @kase.erase(args['a'].to_s, args['b'].to_s) }

    def api_draw(args)
      [args['a'], args['b']].each { |id| type_and_value(id.to_s) }
      edit { @kase.draw(args['a'], args['b'], args['why']) }
    end

    # Moving dots about isn't a reason to redraw the page.
    def api_arrange(args)
      @kase.arrange(args['places'].is_a?(Hash) ? args['places'] : {})
      @kase.save
      {}
    end

    # Names to offer: the ones you've used, then every crew the lists know.
    def api_names(_) = { yours: (@kase.aligned.values.flatten.map { |a| a['to'] } + @memory.names).uniq(&:downcase).first(100), crews: @crews || [] }

    def api_rename(args)
      @kase.rename(args['name'].to_s)
      { case: @kase.name }
    end

    # Only the one that's open, so there's no deleting something you aren't looking at.
    def api_delete(args)
      raise ArgumentError, "that's not the case you're in" unless args['name'] == @kase.name

      @kase.delete
      @kase = Case.new(Time.now.strftime('%Y-%m-%d'), dir: dir)
      { case: @kase.name }
    end

    # ---- what changed ----

    def api_news(_)
      news = @watch.news.first(30).map { |n| { id: n['id'], value: n['id'].split(':', 2).last, type: n['id'][/\A\w+/], group: Kinds.group(n['id'][/\A\w+/].to_sym), at: Time.iso8601(n['at']).strftime('%b %-d, %-l:%M %p'), what: n['what'] } }
      { watching: @watch.ids.size, news: news, checking: @checking }
    end

    # Looks at everything watched again, on the side, since it can take a while.
    def api_check(_)
      return { checking: true } if @checking

      @checking = true
      Thread.new do
        @watch.ids.each do |id|
          type, value = id.split(':', 2)
          report = @fresh.run(type.to_sym, value)
          @lock.synchronize { @watch.update(report) } unless report.facts.empty? && report.links.empty? && report.failed.any?
        end
      ensure
        @checking = false
      end
      { checking: true }
    end

    # Writes the report beside the case and opens it.
    def api_report(args)
      raise ArgumentError, 'nothing to report yet' if @kase.reports.none? { |r| r.type != :paste }

      ids = args['ids'].is_a?(Array) ? args['ids'].map(&:to_s) : nil
      ext, text = case args['format']
                  when 'md' then ['md', Write.markdown(@kase, only: ids)]
                  when 'ioc' then ['ioc.json', Export.json(@kase, only: ids)]
                  else ['html', Write.report(@kase, title: args['title'].to_s, only: ids, explain: args['explain'] != false, graph: args['graph'] != false, timeline: args['timeline'] != false)]
                  end
      path = Write.save(@kase, ext, text)
      launch(path) if ext == 'html'
      { path: path.sub(/\A#{Regexp.escape(Dir.home)}(?=\/)/, '~') }
    end

    # Opens a page somebody wrote. Only the ones scout itself offered, never the indicator.
    def api_open(args)
      url = args['url'].to_s
      offered = @kase.reports.any? { |r| Write.pages(r).include?(url) }
      raise ArgumentError, "scout doesn't open that" unless offered && url.start_with?('https://')

      launch(url)
      {}
    end

    def launch(what)
      Process.detach(spawn('xdg-open', what, in: File::NULL, out: File::NULL, err: File::NULL, pgroup: true))
    rescue SystemCallError
      raise ArgumentError, 'no xdg-open here'
    end

    # The graph as a picture: a file beside the reports, and on the clipboard to paste somewhere.
    def api_picture(args)
      raise ArgumentError, "that isn't a picture" unless args['body'].b.start_with?("\x89PNG\r\n".b)

      path = Write.save(@kase, 'png', args['body'].b)
      { path: path.sub(/\A#{Regexp.escape(Dir.home)}(?=\/)/, '~'), copied: Clipboard.picture(args['body'].b) }
    end

    # The page's own clipboard needs a click it can trust; this always works.
    def api_copy(args)
      raise ArgumentError, 'no clipboard tool (wl-copy, xclip) here' unless Clipboard.copy(args['text'].to_s)

      {}
    end
  end
end
