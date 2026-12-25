# frozen_string_literal: true

require 'json'
require 'net/http'

module Scout
  # The Model Context Protocol, as much of it as tools need: one JSON message a line, in on
  # stdin and out on stdout. With a window to talk to, it only passes messages along to it.
  class Mcp
    # list: gives the tools. call: runs one, and gives [answer, whether it went wrong].
    def initialize(list, call, about: nil)
      @list = list
      @call = call
      @about = about
    end

    # A window that's open, over the same local door the page uses, with a key of its own.
    def self.to_window(url, key)
      ask = lambda do |what|
        uri = URI("#{url}/api/ai")
        res = Net::HTTP.start(uri.host, uri.port, read_timeout: 300) { |c| c.post(uri.path, JSON.generate(what), 'X-Scout-Key' => key, 'Content-Type' => 'application/json') }
        raise "scout said #{res.code}" unless res.is_a?(Net::HTTPSuccess)

        JSON.parse(res.body)
      end
      new(-> { ask[{ list: true }]['tools'] }, ->(name, args) { ask[{ tool: name, args: args }].values_at('answer', 'wrong') })
    end

    def run(input: $stdin, output: $stdout)
      output.sync = true
      while (line = input.gets)
        next if line.strip.empty?

        reply = begin
          answer(JSON.parse(line))
        rescue JSON::ParserError
          { id: nil, error: { code: -32_700, message: 'not JSON' } }
        end
        output.puts(JSON.generate({ jsonrpc: '2.0', **reply })) if reply
      end
    rescue Errno::EPIPE
      nil
    end

    def answer(msg)
      id = msg['id']
      return if id.nil? # a notification, nobody waits for an answer

      case msg['method']
      when 'initialize'
        { id: id, result: { protocolVersion: msg.dig('params', 'protocolVersion') || '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'scout', version: '1.0.0' }, instructions: @about }.compact }
      when 'ping' then { id: id, result: {} }
      when 'tools/list' then { id: id, result: { tools: @list.call } }
      when 'tools/call'
        text, wrong = @call.call(msg.dig('params', 'name').to_s, msg.dig('params', 'arguments') || {})
        { id: id, result: { content: [{ type: 'text', text: JSON.generate(text) }], isError: wrong ? true : false } }
      else { id: id, error: { code: -32_601, message: 'no such method' } }
      end
    rescue StandardError => e
      { id: id, error: { code: -32_603, message: e.message[0, 300] } }
    end
  end
end
