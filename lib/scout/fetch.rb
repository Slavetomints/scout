# frozen_string_literal: true

require 'net/http'
require 'json'
require 'digest'
require 'fileutils'
require 'openssl'

module Scout
  # Requests over https to the services scout asks, kept on disk for a while so looking twice
  # doesn't ask twice. No cookies, one plain User-Agent, and a pause between requests to the
  # same place, since most of these are run by people being generous.
  class Fetch
    AGENT = 'scout (a terminal tool)'
    LIMIT = 60 * 1024 * 1024
    PAUSE = Hash.new(0.15).merge('api.github.com' => 0.5, 'services.nvd.nist.gov' => 6.1, 'api.ethplorer.io' => 1.1, 'api.trongrid.io' => 1.1, 'dns.google' => 0.0, 'raw.githubusercontent.com' => 0.0)
    class Failed < StandardError; end
    # Nothing known: a 404, which for a lookup is an answer and not a failure.
    class Missing < Failed; end

    # Answers nobody has asked for in a long time. Folders in there belong to something else.
    def self.tidy(dir = default_dir, days: 100)
      Dir.each_child(dir) do |f|
        path = File.join(dir, f)
        File.delete(path) if f.match?(/\A\h{32}/) && File.file?(path) && Time.now - File.mtime(path) > days * 86_400
      end
    rescue SystemCallError
      nil
    end

    def self.default_dir
      File.join(ENV['XDG_CACHE_HOME'] || File.join(Dir.home, '.cache'), 'scout')
    end

    def initialize(dir = self.class.default_dir, fresh: false)
      @dir = dir
      @fresh = fresh
      @lock = Mutex.new
      @hosts = {}
    end

    # The body. `headers` carry a key when there is one; `form` or `json` makes it a POST.
    # With `keep`, an old copy will do when the service is down (the big lists).
    def get(url, ttl: 3600, headers: {}, form: nil, json: nil, keep: false)
      name = Digest::SHA256.hexdigest([url, form&.sort, json].compact.inspect)[0, 32]
      kept = read(name)
      if kept && (!@fresh || keep) && Time.now - kept[1] < ttl
        raise Missing, 'nothing known' if kept[0].empty?

        return kept[0]
      end
      begin
        body = ask(url, headers, form, json)
      rescue Missing
        write(name, '')
        raise
      rescue Failed
        raise unless keep && kept && !kept[0].empty?

        return kept[0]
      end
      write(name, body)
      body
    end

    def json(url, **opts)
      JSON.parse(get(url, **opts))
    rescue JSON::ParserError
      raise Failed, "#{URI(url).host} sent something that isn't JSON"
    end

    # One request, waiting our turn with that host, once more if it says to slow down.
    def ask(url, headers = {}, form = nil, json = nil, tries: 2)
      host = URI(url).host
      turn = @lock.synchronize { @hosts[host] ||= { lock: Mutex.new, next: Time.at(0) } }
      turn[:lock].synchronize do
        wait = turn[:next] - Time.now
        sleep(wait) if wait.positive?
        turn[:next] = Time.now + PAUSE[host]
      end
      request(url, headers, form, json)
    rescue Busy => e
      raise Failed, "#{host} is out of free lookups for now" if (tries -= 1).zero? || e.wait > 12

      sleep(e.wait)
      retry
    end

    # Too many requests, and how long it wants us to wait.
    class Busy < Failed
      attr_reader :wait

      def initialize(wait)
        @wait = wait
        super('too many requests')
      end
    end

    private

    def request(url, headers, form, json, hops = 4)
      uri = URI(url)
      raise Failed, 'only https' unless uri.is_a?(URI::HTTPS)

      req = form || json ? Net::HTTP::Post.new(uri) : Net::HTTP::Get.new(uri)
      headers.each { |k, v| req[k] = v }
      req['User-Agent'] = AGENT
      req['Accept'] ||= 'application/json, */*;q=0.5'
      req.set_form_data(form) if form
      if json
        req['Content-Type'] = 'application/json'
        req.body = JSON.generate(json)
      end
      Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 8, read_timeout: 25) do |http|
        http.request(req) do |res|
          case res
          when Net::HTTPSuccess
            body = +''
            begin
              res.read_body do |part|
                body << part
                raise Failed, 'the reply is too big' if body.bytesize > LIMIT
              end
            rescue OpenSSL::SSL::SSLError
              # Some servers hang up without saying goodbye. If all of it arrived, that's fine.
              raise unless whole?(body)
            end
            return body
          when Net::HTTPRedirection
            raise Failed, 'too many redirects' if hops.zero?

            to = URI.join(url, res['location'].to_s)
            # A key only ever goes to the host it's for.
            return request(to.to_s, to.host == uri.host ? headers : {}, nil, nil, hops - 1)
          when Net::HTTPNotFound then raise Missing, 'nothing known'
          when Net::HTTPTooManyRequests, Net::HTTPServiceUnavailable then raise Busy, (res['retry-after'] || 5).to_i.clamp(1, 600)
          when Net::HTTPUnauthorized, Net::HTTPForbidden then raise Failed, "#{uri.host} wouldn't answer (#{res.code}#{headers.empty? ? '' : ', check the key'})"
          else raise Failed, "#{uri.host} said #{res.code}"
          end
        end
      end
    rescue SocketError, SystemCallError, Timeout::Error, OpenSSL::SSL::SSLError, Net::ProtocolError, URI::Error, IOError => e
      why = e.is_a?(Timeout::Error) ? 'took too long' : "can't be reached"
      raise Failed, "#{(URI(url).host rescue 'it')} #{why}"
    end

    def whole?(body)
      JSON.parse(body)
      true
    rescue JSON::ParserError
      false
    end

    def read(name)
      f = File.join(@dir, name)
      [File.binread(f), File.mtime(f)] if File.file?(f)
    rescue SystemCallError
      nil
    end

    def write(name, body)
      FileUtils.mkdir_p(@dir, mode: 0o700)
      tmp = File.join(@dir, "#{name}.#{Process.pid}.#{Thread.current.object_id}")
      File.binwrite(tmp, body)
      File.rename(tmp, File.join(@dir, name))
    rescue SystemCallError
      nil # no cache is only slower
    end
  end
end
