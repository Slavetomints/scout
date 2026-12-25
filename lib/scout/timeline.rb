# frozen_string_literal: true

require 'date'
require_relative 'report'

module Scout
  # When things happened, read out of every dated fact: when a name was bought, a wallet
  # first used, a report written. Things made on the same day were often made together.
  module Timeline
    KINDS = {
      'made' => ['registered', 'allocated', 'first certificate', 'certificates', 'made', 'made on', 'opened', 'first published', 'published', 'written', 'thread started', 'that version'],
      'active' => ['first active', 'last active', 'last token transfer', 'when', 'web scans', 'archived', 'last push', 'last updated', 'latest version'],
      'reported' => ['report', 'ransom payments', 'exploited', 'named as a victim', 'first seen', 'ThreatFox', 'URLhaus', 'MalwareBazaar']
    }.freeze
    KIND = KINDS.flat_map { |k, l| l.map { |x| [x, k] } }.to_h.freeze
    # What a bare label leaves out.
    WORDS = { 'certificates' => 'oldest certificate still valid', 'web scans' => 'last scanned', 'when' => 'happened', 'written' => 'commit written', 'report' => 'report on OTX', 'ransom payments' => 'reported as a ransom address',
              'exploited' => 'on the exploited list', 'that version' => 'that version published', 'latest version' => 'latest version published' }.freeze
    # Being made or first used within this many days of each other is worth pointing out.
    CLOSE = 2
    START = (KINDS['made'] - ['certificates', 'that version', 'published', 'written']) + ['first active']

    Event = Struct.new(:id, :on, :what, :detail, :kind, :source, :label, keyword_init: true)

    module_function

    def events(reports)
      here = reports.to_h { |r| [r.value, true] }
      reports.flat_map do |r|
        # What's known about a URL's host is on the host's own line when it has one.
        r.facts.reject { |f| f.about && here[f.about] }.flat_map { |f| from(r, f) }
      end.uniq { |e| [e.id, e.on, e.what, e.detail] }.sort_by { |e| [e.on, e.id] }
    end

    def from(report, fact)
      kind = KIND[fact.label] or return []
      dates = fact.value.scan(/(?:(first|last|before) )?(\d{4}-\d\d-\d\d)/)
      dates = dates.last(1) if fact.label == 'report' # a title can hold one too
      dates = dates.first(1) unless fact.label == 'archived'
      dates.filter_map do |which, day|
        next unless Date.valid_date?(*day.split('-').map(&:to_i)) && day > '1980'

        what = WORDS[fact.label] || fact.label
        what = "#{which} archived" if fact.label == 'archived'
        what = "already active, or earlier" if which == 'before'
        Event.new(id: report.id, on: day, what: what, detail: fact.value == day ? nil : fact.value, kind: kind, source: fact.source, label: fact.label)
      end
    end

    # Groups of different indicators that started within a couple of days of each other.
    def together(events)
      starts = events.select { |e| START.include?(e.label) && !e.detail.to_s.start_with?('before') }.sort_by(&:on)
      groups = starts.slice_when { |a, b| (Date.parse(b.on) - Date.parse(a.on)) > CLOSE }
      groups.map { |g| g.uniq(&:id) }.select { |g| g.size > 1 }.sort_by { |g| -g.size }
    end
  end
end
