# frozen_string_literal: true

require 'json'
require 'fileutils'
require_relative 'config'
require_relative 'report'
require_relative 'ties'

module Scout
  # A hunt, kept: every indicator looked at, in order, which one led to which, and what you
  # made of it all.
  class Case
    VERDICTS = %w[malicious suspicious benign unknown].freeze
    TLP = ['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED'].freeze
    ABOUT = %w[title author tlp words].freeze
    SURE = %w[low moderate high].freeze
    LONGEST = 20_000

    # notes:   { id => { text, verdict } }
    # aligned: { id => [{ to, sure, why, at }] }, who you say is behind it
    # drawn:   [{ a, b, why, at }], links between two things that are yours
    # places:  { id => [x, y] }, how you arranged the graph
    # asked:   what the AI found, newest first; suggestions until you keep one
    attr_reader :name, :reports, :notes, :about, :aligned, :drawn, :places, :asked

    def self.dir = File.join(Config.data_dir, 'cases')
    def self.file(name, dir = self.dir) = File.join(dir, "#{slug(name)}.json")

    def self.slug(name)
      s = name.to_s.strip.gsub(/[^\p{L}\p{N}._-]+/, '-').gsub(/\A[.-]+|-+\z/, '')
      raise ArgumentError, 'a case needs a name' if s.empty?

      s[0, 80]
    end

    # [name, when it was last touched, how many indicators, its title], newest first.
    def self.all(dir = self.dir)
      Dir.glob(File.join(dir, '*.json')).filter_map do |f|
        c = JSON.parse(File.read(f)) rescue { 'reports' => [] } # damaged, but still there
        next unless c.is_a?(Hash) && c['reports']

        [File.basename(f, '.json'), File.mtime(f), c['reports'].count { |r| r['type'] != 'paste' }, c.dig('about', 'title')]
      end.sort_by { |_, at, _| at }.reverse
    end

    def initialize(name, dir: self.class.dir)
      @name = self.class.slug(name)
      @path = self.class.file(@name, dir)
      @reports = []
      @notes = {}
      @about = {}
      @aligned = {}
      @drawn = []
      @places = {}
      @asked = []
      @gone = {}
      @saved = nil
      return unless File.file?(@path)

      @seen = File.mtime(@path)
      kept = read
      @reports = kept['reports'].map { |r| Report.from_h(r) }
      @notes = kept['notes'] || {}
      @about = kept['about'] || {}
      @aligned = kept['aligned'] || {}
      @drawn = kept['drawn'] || []
      @places = kept['places'] || {}
      @asked = kept['asked'] || []
      @saved = state
    end

    def [](id) = @reports.find { |r| r.id == id }

    # Looking at something again replaces what was known, in the same place on the trail.
    def add(report)
      @gone.delete(report.id)
      at = @reports.index { |r| r.id == report.id }
      return @reports << report unless at

      report.from = @reports[at].from
      report.rel = @reports[at].rel
      @reports[at] = report
    end

    def remove(id)
      gone = self[id] or return
      @reports.delete(gone)
      [@notes, @aligned, @places].each { |h| h.delete(id) }
      @drawn.reject! { |d| [d['a'], d['b']].include?(id) }
      @gone[id] = true
      # What it led to stays, joined to where it came from.
      @reports.each { |r| r.from = gone.from if r.from == id }
    end

    # ---- what you make of it ----

    # Your word on one indicator. The services only ever say what they've seen.
    def note(id, text: nil, verdict: nil)
      raise ArgumentError, 'not in this case' unless self[id]

      n = @notes[id] || {}
      n = n.merge('text' => tidy(text)) if text
      n = n.merge('verdict' => VERDICTS.include?(verdict) ? verdict : nil) if verdict
      n = n.reject { |_, v| v.to_s.empty? }
      n.empty? ? @notes.delete(id) : @notes[id] = n
    end

    def text(id) = @notes.dig(id, 'text')
    def verdict(id) = @notes.dig(id, 'verdict')

    # Your attribution: this is the work of `to`, which can be a crew everybody knows or a
    # cluster you just named. Saying it again replaces what you said before.
    def align(id, to, sure: 'low', why: '', by: nil)
      raise ArgumentError, 'not in this case' unless self[id]

      to = Text.clean(to)[0, 80]
      raise ArgumentError, 'align it with whom?' if to.empty?
      raise ArgumentError, 'confidence is low, moderate or high' unless SURE.include?(sure)

      list = (@aligned[id] || []).reject { |a| a['to'].casecmp?(to) }
      @aligned[id] = [*list, { 'to' => to, 'sure' => sure, 'why' => tidy(why)[0, 2000], 'at' => Time.now.iso8601, 'by' => by }.compact]
    end

    # Findings go in beside your own words, never among them.
    def keep_findings(found) = @asked = [found, *@asked].first(12)
    def drop_findings(at) = @asked = @asked.reject { |a| a['at'] == at }

    def unalign(id, to)
      left = (@aligned[id] || []).reject { |a| a['to'].casecmp?(to.to_s) }
      left.empty? ? @aligned.delete(id) : @aligned[id] = left
    end

    # A link of your own between two things. Neither has to have been looked up.
    def draw(one, two, why, by: nil)
      raise ArgumentError, 'a link needs two different things' if one == two || [one, two].any? { |i| i.to_s.empty? }

      why = Text.clean(why)[0, 200]
      raise ArgumentError, 'say what links them' if why.empty?

      erase(one, two)
      @drawn << { 'a' => one, 'b' => two, 'why' => why, 'at' => Time.now.iso8601, 'by' => by }.compact
    end

    def erase(one, two) = @drawn.reject! { |d| [d['a'], d['b']].sort == [one, two].sort }

    # Where every dot sits. An empty hash forgets it.
    def arrange(places)
      raise ArgumentError, 'too many dots' if places.size > 5000

      @places = places.to_h { |id, at| [id.to_s, Array(at).first(2).map { |n| Float(n).round(1) }] }.reject { |_, at| at.size < 2 || at.any? { |n| n.nan? || n.abs > 1e6 } }
    end

    # Title, author, TLP and the words that go on top of the report.
    def describe(**what)
      what.transform_keys(&:to_s).slice(*ABOUT).each do |k, v|
        v = tidy(v)
        raise ArgumentError, "#{v} isn't a TLP marking" if k == 'tlp' && !v.empty? && !TLP.include?(v)

        v.empty? ? @about.delete(k) : @about[k] = v
      end
    end

    def title = @about['title'] || @name

    # Line breaks are meant, everything else that isn't text goes.
    def tidy(text) = text.to_s.lines.map { |l| Text.clean(l.chomp) }.join("\n").strip[0, LONGEST]

    # ---- on disk ----

    def rename(name)
      to = self.class.slug(name)
      return if to == @name
      raise ArgumentError, "there's already a case called #{to}" if File.exist?(path_for(to))

      save
      old = @path
      File.rename(old, path_for(to)) if File.file?(old)
      Dir.glob(File.join(File.dirname(old), 'reports', "#{glob(@name)}.{html,md,ioc.json,png}")).each { |f| File.rename(f, File.join(File.dirname(f), to + File.basename(f).delete_prefix(@name))) }
      @name = to
      @path = path_for(to)
    end

    # The case and everything written from it.
    def delete
      FileUtils.rm_f([@path, *Dir.glob(File.join(File.dirname(@path), 'reports', "#{glob(@name)}.{html,md,ioc.json,png}"))])
      @reports = []
      [@notes, @about, @aligned, @places].each(&:clear)
      @drawn = []
      @asked = []
      @saved = state
    end

    # The trail as [report, depth], each one under what led to it.
    def tree
      ids = @reports.map(&:id)
      kids = @reports.group_by { |r| ids.include?(r.from) && r.from != r.id ? r.from : nil }
      seen = {}
      walk = lambda do |list, depth|
        (list || []).flat_map do |r|
          next [] if seen[r.id]

          seen[r.id] = true
          [[r, depth], *walk[kids[r.id], depth + 1]]
        end
      end
      walk[kids[nil], 0] + @reports.reject { |r| seen[r.id] }.map { |r| [r, 0] }
    end

    def ties = Ties.find(@reports.reject { |r| r.type == :paste }, @aligned)
    # The case itself, or something written from it, which goes in a folder of its own.
    def path(ext = nil) = ext ? File.join(File.dirname(@path), 'reports', "#{@name}.#{ext}") : @path

    # Written only when something changed, and never half written.
    def save
      return if state == @saved || (@reports.empty? && @about.empty? && !File.file?(@path))

      catch_up
      FileUtils.mkdir_p(File.dirname(@path), mode: 0o700)
      tmp = "#{@path}.#{Process.pid}"
      File.write(tmp, JSON.pretty_generate(name: @name, about: @about, notes: @notes, aligned: @aligned, drawn: @drawn, places: @places, asked: @asked, reports: @reports.map(&:to_h)), perm: 0o600)
      File.rename(tmp, @path)
      @seen = File.mtime(@path)
      @saved = state
    end

    private

    def state = [@reports.map { |r| [r.id, r.changes, r.from] }, @notes.dup, @about.dup, @aligned.dup, @drawn.dup, @places, @asked]
    def path_for(name) = File.join(File.dirname(@path), "#{name}.json")
    def glob(name) = name.gsub(/[\[\]{}*?\\]/) { |c| "\\#{c}" }

    def read
      JSON.parse(File.read(@path)).tap { |c| c.fetch('reports') }
    rescue JSON::ParserError, KeyError, TypeError
      raise ArgumentError, "the case file #{@path} is damaged"
    end

    # The terminal and the window can have the same case open. Whoever saves second takes in
    # what the other one added first.
    def catch_up
      return if !File.file?(@path) || File.mtime(@path) == @seen

      theirs = read
      have = @reports.to_h { |r| [r.id, true] }
      theirs['reports'].each { |r| @reports << Report.from_h(r) unless have["#{r['type']}:#{r['value']}"] || @gone["#{r['type']}:#{r['value']}"] }
      (theirs['notes'] || {}).each { |id, n| @notes[id] ||= n if self[id] }
      (theirs['aligned'] || {}).each { |id, l| @aligned[id] ||= l if self[id] }
      @drawn |= theirs['drawn'] || []
      @asked = (@asked | (theirs['asked'] || [])).sort_by { |a| a['at'].to_s }.reverse.first(12)
      @about = (theirs['about'] || {}).merge(@about)
    rescue ArgumentError
      nil # theirs is damaged, ours isn't
    end
  end
end
