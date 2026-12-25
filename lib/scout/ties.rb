# frozen_string_literal: true

require_relative 'report'

module Scout
  # What separate indicators have in common: an address two domains both used, a wallet two
  # others both paid, the same ownership token. Each is weighed by how hard it is to explain
  # any other way, since two domains on Cloudflare have nothing to do with each other.
  module Ties
    # what: what's shared, how: { report id => how it has it }, weight: 0 to 6
    Tie = Struct.new(:what, :type, :value, :how, :weight, keyword_init: true) do
      def strength = weight >= 4 ? 'strong' : weight >= 2 ? 'some' : 'weak'
    end

    module_function

    # aligned: who you say is behind each one, which counts for as much as you were sure.
    def find(reports, aligned = {})
      seen = Hash.new { |h, k| h[k] = [] }
      reports.each { |r| (traits(r) + yours(aligned[r.id])).each { |t| seen[t[:key]] << [r, t] } }
      seen.filter_map do |_, list|
        by = list.group_by { |r, _| r.id }.transform_values { |l| l.max_by { |_, t| t[:weight] } }
        next if by.size < 2 || only_the_trail?(by.values)

        rows = by.values.map(&:last)
        shared = rows.reject { |t| t[:itself] }
        # As strong as the best two of them make it: one lukewarm source doesn't undo four
        # sure ones. When it's one of the indicators itself, the best single link counts.
        best = shared.map { |t| t[:weight] }.sort.reverse
        weight = (shared.size == rows.size ? best[1] : best[0]).to_f
        next if weight.zero?

        # The more of them share it, the less it's chance, except for what's common anyway.
        weight += [(by.size - 2) * 0.5, 1].min if weight >= 2
        first = shared.first
        Tie.new(what: first[:what], type: first[:type], value: first[:value], weight: weight, how: by.transform_values { |(_, t)| t[:how] })
      end.sort_by { |t| [-t.weight, -t.how.size, t.value] }
    end

    def traits(r)
      list = [{ key: r.id, itself: true, weight: 6, how: 'is it', type: r.type, value: r.value, what: IOC::KINDS[r.type] }]
      r.facts.each { |f| list << { key: "#{f.label}=#{f.value.downcase}", weight: f.tie.to_f, how: f.label, value: f.value, what: f.label } if f.tie.to_f.positive? }
      r.links.each do |l|
        w = l.common ? 0.3 : l.tie.to_f
        list << { key: "#{l.type}:#{l.value}", weight: w, how: l.rel, type: l.type, value: l.value, what: IOC::KINDS[l.type] } if w.positive?
      end
      r.leads.each { |l| list << { key: "lead=#{l.name.downcase.gsub(/[^\p{L}\p{N}]/, '')}", weight: l.kind == :sanction ? 1 : [l.score, 3].min * 0.8, how: "#{l.source} says so", value: l.name, what: 'named as' } }
      list
    end

    SURE = { 'low' => 1, 'moderate' => 2.5, 'high' => 4 }.freeze
    def yours(list)
      (list || []).map { |a| { key: "yours=#{a['to'].downcase}", weight: SURE.fetch(a['sure'], 1), how: "#{a['sure']} confidence", value: a['to'], what: 'aligned with' } }
    end

    # One came from the other, by this very link. True, and already on the trail.
    def only_the_trail?(pairs)
      return false unless pairs.size == 2

      (a, x), (b, y) = pairs
      (x[:itself] && a.from == b.id) || (y[:itself] && b.from == a.id)
    end
  end
end
