# frozen_string_literal: true

require 'json'
require 'fileutils'
require 'time'
require_relative 'config'
require_relative 'hunt'

module Scout
  # Things to keep an eye on: what they looked like last time, and what's different now.
  class Watch
    # What's worth being told about. The rest wobbles by itself.
    FACTS = ['registrar', 'registrant', 'registered', 'expires', 'status', 'name server', 'mail server', 'zone contact', 'ownership token', 'page title',
             'announced by', 'open ports', 'tags', 'spamhaus DROP', 'botnet C2', 'sanctions', 'ransom payments', 'scanning the internet', 'named as a victim', 'recent claims',
             'online', 'known file', 'VirusTotal', 'ThreatFox', 'URLhaus', 'MalwareBazaar', 'exploited', 'ransomware use', 'severity', 'received', 'sent', 'transactions',
             'last active', 'last token transfer', 'tokens', 'holds', 'networks'].freeze
    LINKS = ['resolves to', 'served from', 'an alias for', 'same domain, in a certificate', 'on the same certificate', 'has hosted', 'calls itself', 'leak site', 'site of', 'announces'].freeze

    def self.path = File.join(Config.data_dir, 'watch.json')

    def initialize(path = self.class.path)
      @path = path
      @seen = File.file?(path) ? JSON.parse(File.read(path)) : {}
    rescue JSON::ParserError
      raise ArgumentError, "#{path} is damaged"
    end

    # What changed lately, newest first: { 'id', 'at', 'what' => [...] }.
    def news = File.file?(diary) ? JSON.parse(File.read(diary)) : []
    def diary = @path.sub(/(?:\.json)?\z/, '-news.json')

    def ids = @seen.keys
    def on?(id) = @seen.key?(id)

    def add(report)
      @seen[report.id] = snapshot(report)
      save
    end

    def remove(id)
      gone = @seen.delete(id)
      save if gone
      !gone.nil?
    end

    # What changed since last time, in words. Takes the new picture as the one to compare with.
    def update(report)
      old = @seen[report.id] || {}
      now = snapshot(report)
      # Whoever didn't answer today hasn't said anything changed.
      quiet = report.failed.keys.map { |k| k.sub(/ \(.*\)\z/, '') }
      old.each { |k, v| now[k] ||= v if quiet.include?(k.split("\t").first) }
      news = (now.keys | old.keys).flat_map { |k| difference(k.split("\t").last, old[k] || [], now[k] || []) }
      @seen[report.id] = now
      save
      tell(report.id, news) if news.any?
      news
    end

    private

    # Kept so it can still be read when the notification is long gone.
    def tell(id, what)
      kept = [{ id: id, at: Time.now.iso8601, what: what }, *(news rescue [])].first(200)
      File.write("#{diary}.#{Process.pid}", JSON.pretty_generate(kept), perm: 0o600)
      File.rename("#{diary}.#{Process.pid}", diary)
    end

    # One value that became another reads as a change; lists read as what came and went.
    def difference(label, was, is)
      return [] if was.sort == is.sort
      return ["#{label}: #{was[0]} is now #{is[0]}"] if was.size == 1 && is.size == 1

      (is - was).first(5).map { |v| "new #{label}: #{v}" } + (was - is).first(5).map { |v| "no more #{label}: #{v}" }
    end

    # { "source\tlabel" => [values] }
    def snapshot(report)
      # Prices move all day; amounts are what matter.
      facts = report.facts.select { |f| FACTS.include?(f.label) }.map { |f| ["#{f.source}\t#{f.label}", f.value.sub(/ \(\$[\d,]+ today\)/, '').sub(/ \(\d+ days ago\)/, '').sub(/, last \d{4}-\d\d-\d\d\z/, '')] }
      links = report.links.reject(&:common).flat_map do |l|
        rel = LINKS.find { |r| l.rel.include?(r) } or next []
        [["#{l.source.split(', ').first}\t#{rel}", l.value]]
      end
      (facts + links).group_by(&:first).transform_values { |v| v.map(&:last).uniq }
    end

    def save
      FileUtils.mkdir_p(File.dirname(@path), mode: 0o700)
      File.write("#{@path}.#{Process.pid}", JSON.pretty_generate(@seen), perm: 0o600)
      File.rename("#{@path}.#{Process.pid}", @path)
    end
  end
end
