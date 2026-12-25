# frozen_string_literal: true

require 'json'
require_relative 'case'

module Scout
  # What your other cases already know: whether something turned up before, what you said
  # about it then, and everything you ever aligned with a name.
  class Memory
    # case_name: which one, at: when it was looked up, how: looked up, or what it was to
    # something that was; verdict, note and aligned are what you said about it.
    Seen = Struct.new(:case_name, :title, :at, :how, :verdict, :note, :aligned, keyword_init: true)

    def initialize(dir = Case.dir)
      @dir = dir
      @files = {} # path => [mtime, what's in it]
      @lock = Mutex.new
    end

    # Where else this came up, newest first.
    def seen(id, except: nil)
      cases(except).filter_map do |name, c|
        own = c[:looked][id]
        how = own ? 'looked up' : c[:leads][id] or next
        Seen.new(case_name: name, title: c[:title], at: own || c[:at], how: how, verdict: c[:notes].dig(id, 'verdict'), note: c[:notes].dig(id, 'text'), aligned: c[:aligned][id] || [])
      end.sort_by { |s| s.at.to_s }.reverse
    end

    # Everything you put under a name: [[case, id, alignment], ...].
    def under(who, except: nil)
      cases(except).flat_map { |name, c| c[:aligned].flat_map { |id, list| list.select { |a| a['to'].casecmp?(who) }.map { |a| [name, id, a] } } }
    end

    # The names you've used, most used first.
    def names = cases.flat_map { |_, c| c[:aligned].values.flatten.map { |a| a['to'] } }.tally.sort_by { |_, n| -n }.map(&:first)

    private

    def cases(except = nil)
      @lock.synchronize do
        now = Dir.glob(File.join(@dir, '*.json'))
        @files.select! { |f, _| now.include?(f) }
        now.filter_map do |f|
          name = File.basename(f, '.json')
          [name, load(f)] if name != except && load(f)
        end
      end
    end

    # A case boiled down to what's worth remembering, read again only when it changed.
    def load(file)
      at = File.mtime(file)
      return @files[file][1] if @files[file]&.first == at

      @files[file] = [at, boil(JSON.parse(File.read(file)))]
      @files[file][1]
    rescue JSON::ParserError, SystemCallError, NoMethodError, TypeError
      nil # one broken file shouldn't hide the others
    end

    def boil(c)
      real = c['reports'].reject { |r| r['type'] == 'paste' }
      leads = {}
      real.each { |r| (r['links'] || []).each { |l| leads["#{l['type']}:#{l['value']}"] ||= "#{l['rel']}, from #{r['value']}" unless l['common'] || l['rel'] == 'search by hand' } }
      { title: c.dig('about', 'title'), at: real.map { |r| r['at'] }.max, looked: real.to_h { |r| ["#{r['type']}:#{r['value']}", r['at']] }, leads: leads, notes: c['notes'] || {}, aligned: c['aligned'] || {} }
    end
  end
end
