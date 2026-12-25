# frozen_string_literal: true

require 'time'
require_relative 'ioc'
require_relative 'text'

module Scout
  # One thing known: a label, a value, and who said so. `tie` is how much it means when two
  # indicators share it, 0 (nothing) to 5 (hard to explain any other way).
  Fact = Struct.new(:label, :value, :source, :tone, :tie, :about, keyword_init: true)

  # A name someone has put to this: a crew, a malware family, a sanctions list. Always with
  # who says so, because that's all attribution ever is.
  Lead = Struct.new(:name, :kind, :why, :source, :link, :score, keyword_init: true)

  # Something this leads to. `common` marks what half the internet shares.
  Link = Struct.new(:type, :value, :rel, :source, :note, :common, :hot, :tie, keyword_init: true)

  # Everything found about one indicator, filled in as the answers arrive.
  class Report
    attr_reader :type, :value, :at, :facts, :leads, :links, :asked, :changes
    attr_accessor :from, :rel, :threads

    def initialize(type, value, from: nil, rel: nil)
      @type = type
      @value = value
      @from = from
      @rel = rel
      @at = Time.now
      @facts = []
      @leads = []
      @links = []
      @asked = {}
      @changes = 0
      @lock = Mutex.new
    end

    def id = "#{@type}:#{@value}"
    def busy? = @asked.value?(:asking)
    def waiting = @asked.count { |_, v| v == :asking }
    # What didn't answer, and why; what was left out on purpose isn't a failure.
    def failed = @asked.select { |_, v| v.is_a?(String) && !v.start_with?('skipped') }
    def skipped = @asked.select { |_, v| v.is_a?(String) && v.start_with?('skipped') }
    def empty? = @facts.empty? && @leads.empty? && @links.empty?

    def mark(source, state)
      @lock.synchronize do
        @asked[source] = state
        @changes += 1
      end
    end

    # Takes in what one source found, all at once.
    def add(facts, leads, links)
      @lock.synchronize do
        facts.each { |f| @facts << f unless @facts.any? { |g| g.label == f.label && g.value == f.value && g.about == f.about } }
        leads.each { |l| merge_lead(l) }
        links.each { |l| merge_link(l) }
        @leads = @leads.sort_by { |l| [-l.score, l.name] }
        @changes += 1
      end
    end

    def to_h
      @lock.synchronize do
        { type: @type, value: @value, from: @from, rel: @rel, at: @at.iso8601, asked: @asked.transform_values(&:to_s),
          facts: @facts.map { |f| f.to_h.compact }, leads: @leads.map { |l| l.to_h.compact }, links: @links.map { |l| l.to_h.compact } }
      end
    end

    # Back from a saved case.
    def self.from_h(hash)
      h = hash.transform_keys(&:to_sym)
      r = new(h[:type].to_sym, h[:value], from: h[:from], rel: h[:rel])
      sym = ->(x) { x.transform_keys(&:to_sym) }
      # Saved while a question was still out, so that answer never came.
      states = { 'ok' => :ok, 'nothing' => :nothing, 'asking' => 'closed before it answered' }
      r.instance_eval do
        @at = Time.iso8601(h[:at])
        @asked = h[:asked].transform_values { |v| states[v] || v }
        @facts = h[:facts].map { |f| Fact.new(**sym[f].then { |x| x.merge(tone: x[:tone]&.to_sym) }) }
        @leads = h[:leads].map { |l| Lead.new(**sym[l].then { |x| x.merge(kind: x[:kind]&.to_sym) }) }
        @links = h[:links].map { |l| Link.new(**sym[l].then { |x| x.merge(type: x[:type].to_sym) }) }
      end
      r
    end

    private

    # Two sources naming the same thing is one lead with two reasons.
    def merge_lead(lead)
      same = @leads.find { |l| l.name.casecmp?(lead.name) && l.kind == lead.kind }
      return @leads << lead unless same

      same.why = [same.why, lead.why].uniq.join('; ')
      same.source = [same.source, lead.source].flat_map { |s| s.split(', ') }.uniq.join(', ')
      same.link ||= lead.link
      same.score = [same.score, lead.score].max + 1
    end

    def merge_link(link)
      return if link.type == @type && link.value == @value

      same = @links.find { |l| l.type == link.type && l.value == link.value }
      return @links << link unless same

      same.rel = "#{same.rel}, #{link.rel}" unless same.rel.include?(link.rel)
      same.source = [same.source, link.source].flat_map { |s| s.split(', ') }.uniq.join(', ')
      same.hot ||= link.hot
      same.note = link.note if same.note.to_s.empty?
      same.tie = [same.tie, link.tie].compact.max
    end
  end
end
