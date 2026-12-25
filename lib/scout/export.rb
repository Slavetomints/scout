# frozen_string_literal: true

require 'digest'
require 'json'
require_relative 'explain'

module Scout
  # A case in the shape of schema/ioc.schema.json, for other tools. Only what somebody said
  # goes in, with who said it. A verdict is there only when you gave one, and there's never a
  # status or an action, since knowing it's bad isn't deciding to block it.
  module Export
    URL_SPACE = '6ba7b8119dad11d180b400c04fd430c8'
    CURRENCY = { btc: 'BTC', ltc: 'LTC', doge: 'DOGE', eth: 'ETH', trx: 'TRX', xmr: 'XMR', sol: 'SOL' }.freeze
    CREWS = %i[crew].freeze
    # Kinds the schema wants a detail for that the value alone doesn't give (which network,
    # which protocol). Rather than guess, they go out under its own escape hatch.
    UNSURE = %i[smart_contract community_id network_traffic crypto_wallet other].freeze

    module_function

    def bundle(kase, only: nil)
      reports = kase.reports.reject { |r| r.type == :paste || (only && !only.include?(r.id)) }
      { schema_version: '1.0.0', title: kase.title, description: kase.about['words'], author: kase.about['author'], tlp: kase.about['tlp'], created: stamp(Time.now), iocs: reports.map { |r| ioc(r, kase) } }.compact
    end

    def json(kase, **opts) = "#{JSON.pretty_generate(bundle(kase, **opts))}\n"

    def stamp(time) = time.utc.strftime('%Y-%m-%dT%H:%M:%SZ')

    # The schema's name for a kind, and what it insists on knowing beside the value.
    def kind(type, value = '')
      return ['other', { custom_type: 'threat_name' }] if type == :name
      return ['other', { custom_type: type.to_s }] if UNSURE.include?(type)
      return ['detection_rule', { rule_format: rule_format(value) }] if type == :detection_rule

      name = Kinds::SCHEMA[type] || type.to_s
      [name, CURRENCY[type] && { currency: CURRENCY[type] }]
    end

    def rule_format(text)
      case text
      when /\A\s*(?:import\s+"\w+"\s*)*(?:(?:private|global)\s+)*rule\s+\w+[^{]*\{/ then 'yara'
      when /^logsource:/ then 'sigma'
      else 'other'
      end
    end

    # The same thing gets the same id every time, whoever exports it.
    def id(name, value, more)
      sum = Digest::SHA1.digest([URL_SPACE].pack('H*') + [name, value, *more&.values].join(':')).bytes.first(16)
      sum[6] = (sum[6] & 0x0f) | 0x50
      sum[8] = (sum[8] & 0x3f) | 0x80
      sum.pack('C*').unpack1('H*').sub(/\A(.{8})(.{4})(.{4})(.{4})(.{12})\z/, '\1-\2-\3-\4-\5')
    end

    def ioc(r, kase)
      name, more = kind(r.type, r.value)
      crews, rest = r.leads.reject { |l| l.kind == :sanction }.partition { |l| CREWS.include?(l.kind) }
      said = r.facts.group_by(&:source)
      out = {
        id: id(name, r.value, more), type: name, value: r.value, value_defanged: IOC.defang(r.type, r.value), verdict: kase.verdict(r.id), notes: kase.text(r.id), fields: more,
        sources: said.keys.map { |s| { name: s, source_type: 'osint', collected: stamp(r.at.dup) } },
        malware: refs(rest.select { |l| %i[malware ransomware tool].include?(l.kind) }), threat_actors: yours(kase, r) + refs(crews),
        attack: r.links.select { |l| l.type == :attack }.map { |l| { technique_id: l.value } }.first(40),
        vulnerabilities: r.links.select { |l| l.type == :cve }.map(&:value).first(60),
        relationships: r.links.reject { |l| l.common || %i[attack cve].include?(l.type) }.first(100).map { |l| tie(l) } + drawn(kase, r),
        enrichments: said.map { |s, l| { provider: s, queried_at: stamp(r.at.dup), data: l.group_by { |f| f.about ? "#{f.about}: #{f.label}" : f.label }.transform_values { |x| x.map(&:value).join('; ') } } },
        references: r.leads.map(&:link).compact.grep(%r{\Ahttps://[\w.-]+/}).uniq
      }
      out.reject { |_, v| v.nil? || (v.respond_to?(:empty?) && v.empty?) }
    end

    # A name is only as good as whoever gave it, so that goes along.
    def refs(leads) = leads.map { |l| { name: l.name, x_said_by: l.source, x_why: l.why } }

    # What you said yourself goes first, marked as an analyst's word.
    def yours(kase, r) = (kase.aligned[r.id] || []).map { |a| { name: a['to'], x_said_by: 'analyst', x_confidence: a['sure'], x_why: a['why'] }.reject { |_, v| v.to_s.empty? } }

    def drawn(kase, r)
      kase.drawn.select { |d| d['a'] == r.id }.map do |d|
        type, value = d['b'].split(':', 2)
        { relationship_type: d['why'], target_type: kind(type.to_sym).first, target_value: value, direction: 'outbound', source: 'analyst' }
      end
    end

    def tie(link)
      { relationship_type: link.rel, target_type: kind(link.type).first, target_value: link.value, direction: 'outbound', source: link.source, description: link.note }.reject { |_, v| v.to_s.empty? }
    end
  end
end
