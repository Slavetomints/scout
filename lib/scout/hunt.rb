# frozen_string_literal: true

require_relative 'more_sources'

module Scout
  module Sources
    # Reading comes first, then the lists, then everybody else.
    ALL = [Source.new(:itself, 'reading it', IOC::TYPES - [:name], :local, nil, method(:itself)), *FIRST.take_while(&:local?), *MORE.take_while(&:local?),
           *FIRST.drop_while(&:local?), *MORE.drop_while(&:local?)].freeze
  end

  # Sends one indicator to every source that knows its kind, all at once.
  class Hunt
    attr_reader :config, :lists

    def initialize(config: Config.new, fetch: Fetch.new)
      @config = config
      @fetch = fetch
      @lists = Lists.new(fetch)
      @seats = SizedQueue.new(24) # how many questions are out at once
    end

    # Which sources would be asked, and for the others why not.
    def plan(type, value)
      Sources::ALL.select { |s| s.types.include?(type) }.to_h { |s| [s, refusal(s, type, value)] }
    end

    def refusal(source, type, value)
      return if source.local?
      return 'never sent anywhere' if Kinds::PRIVATE.include?(type)
      return 'private address' if %i[ipv4 ipv6].include?(type) && !Sources.public_ip?(IPAddr.new(value))
      return 'local only' if @config.mode == 'local'
      return 'quiet' if @config.mode == 'quiet' && source.where == :dns
      return 'turned off' if @config.skip.include?(source.id.to_s)

      'needs a key' if source.key && !@config.key_set?(source.key)
    end

    # Starts looking and gives the report at once; it fills in as answers come. A URL or an
    # address on someone's own domain brings that host's answers along.
    def start(type, value, from: nil, rel: nil)
      report = Report.new(type, value, from: from, rel: rel)
      jobs = [[type, value, nil], *host(type, value)]
      threads = jobs.flat_map do |t, v, about|
        plan(t, v).map do |source, no|
          name = about ? "#{source.title} (host)" : source.title
          name = "#{name} (as a transaction)" if source.id == :bitcoin_tx
          report.mark(name, no ? "skipped: #{no}" : :asking)
          Thread.new { look(report, source, name, t, v, about) } unless no
        end
      end
      report.threads = threads.compact
      report
    end

    # The same, waiting for the last answer.
    def run(type, value, **opts)
      r = start(type, value, **opts)
      r.threads.each(&:join)
      r
    end

    private

    def host(type, value)
      name = case type
             when :url then value[%r{//(?:[^@/]*@)?([^/:?#]+)}, 1]
             when :email then value.split('@').last
             when :host_port then value[/\A[^:]+/]
             when :ip_port then value[/\A(.+):\d+\z/, 1].delete('[]')
             end or return []
      name = name.downcase
      return [] if type == :email && Sources::MAILBOXES.include?(name)

      kind = IOC.identify(name)&.first
      %i[domain ipv4 onion].include?(kind) ? [[kind, name, name]] : []
    end

    def look(report, source, name, type, value, about)
      @seats.push(true)
      q = Ask.new(source.title, type, value, fetch: @fetch, lists: @lists, config: @config, about: about)
      begin
        source.run.call(q)
        state = q.found? ? :ok : :nothing
      rescue Fetch::Missing
        state = q.found? ? :ok : :nothing
      rescue Fetch::Failed => e
        state = e.message
      rescue StandardError => e
        # A reply shaped some new way: say so, and keep what was already read from it.
        state = "didn't make sense (#{e.class})"
      end
      report.add(q.facts, q.leads, q.links)
      report.mark(name, state)
    ensure
      @seats.pop
    end
  end
end
