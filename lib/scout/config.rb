# frozen_string_literal: true

require 'yaml'
require 'fileutils'

module Scout
  # Settings from ~/.config/scout/config.yml. Everything has a default, so no file is fine.
  class Config
    KEYS = %w[otx abusech virustotal].freeze
    DEFAULTS = { 'author' => '', 'mode' => 'all', 'skip' => [], 'keys' => {}, 'ai' => {} }.freeze
    # Which command, model and effort investigates, and how many lookups it gets.
    AI = { 'command' => 'claude', 'model' => 'opus', 'effort' => 'medium', 'lookups' => 25 }.freeze
    # all: everything. quiet: no DNS, so nothing reaches a domain's own name servers.
    # local: only the lists on this machine; the indicator goes nowhere.
    MODES = %w[all quiet local].freeze

    attr_reader :path, :problem
    attr_accessor :mode

    def self.default_path
      File.join(ENV['XDG_CONFIG_HOME'] || File.join(Dir.home, '.config'), 'scout', 'config.yml')
    end

    def self.data_dir
      File.join(ENV['XDG_DATA_HOME'] || File.join(Dir.home, '.local', 'share'), 'scout')
    end

    def initialize(path = self.class.default_path)
      @path = path
      @data = DEFAULTS
      @found = {}
      @lock = Mutex.new
      if File.file?(path)
        loaded = YAML.safe_load_file(path) || {}
        raise TypeError, 'it should be a list of "name: value" lines' unless loaded.is_a?(Hash)

        @data = DEFAULTS.merge(loaded.compact)
      end
      @mode = MODES.include?(@data['mode']) ? @data['mode'] : 'all'
    rescue Psych::Exception, TypeError, SystemCallError => e
      # A typo shouldn't stop the hunt: run on the defaults and say so. Except about what may
      # leave the machine, where not knowing means the careful answer.
      @mode = 'local'
      @problem = "config.yml: #{e.message.lines.first.strip} (so nothing is being asked until it's fixed)"
    end

    def author = @data['author'].to_s
    def ai = AI.merge(@data['ai'].is_a?(Hash) ? @data['ai'].compact.slice(*AI.keys) : {})
    def skip = Array(@data['skip']).map(&:to_s)

    def key_set?(name)
      !raw_key(name).empty?
    end

    # A key, from the config, the environment, or 1Password when it's written op://vault/item/field.
    def key(name)
      raw = raw_key(name)
      return if raw.empty?
      return raw unless raw.start_with?('op://')

      @lock.synchronize do
        @found[name] ||= begin
          out = IO.popen(['op', 'read', '--no-newline', raw], err: File::NULL, &:read).to_s.strip
          raise Fetch::Failed, "1Password didn't give the #{name} key" if out.empty?

          out
        end
      end
    rescue SystemCallError
      raise Fetch::Failed, 'the op command is missing, so no 1Password keys'
    end

    private

    def raw_key(name)
      (ENV["SCOUT_#{name.upcase}_KEY"] || (@data['keys'].is_a?(Hash) ? @data['keys'][name] : nil)).to_s.strip
    end
  end
end
