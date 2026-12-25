# frozen_string_literal: true

require 'cgi'
require 'digest'
require 'open3'
require 'tempfile'
require_relative 'ioc'
require_relative 'text'

module Scout
  # Reads what's dropped on it: reports, spreadsheets, emails and samples. Everything stays on
  # this machine. A sample is never opened, only hashed.
  module Files
    LIMIT = 80 * 1024 * 1024
    TEXT_LIMIT = 8 * 1024 * 1024
    MAGIC = { "\x7fELF" => 'an ELF program', 'MZ' => 'a Windows program', "\xCF\xFA\xED\xFE" => 'a Mac program', "\xCA\xFE\xBA\xBE" => 'a Mac program or Java class', "PK\x03\x04" => 'a zip or something built on one', "Rar!" => 'a RAR archive',
              "7z\xBC\xAF" => 'a 7-Zip archive', "\x1F\x8B" => 'gzip', "\xD0\xCF\x11\xE0" => 'an old Office file or an MSI', 'dex' => 'an Android program', "L\x00\x00\x00" => 'a Windows shortcut', "\x89PNG" => 'a picture', "\xFF\xD8\xFF" => 'a picture',
              'GIF8' => 'a picture' }.transform_keys(&:b).freeze

    # text: what to look for indicators in. prints: [kind, hash, name] of the file itself, or of
    # what was attached to it. what: what it seems to be.
    Read = Struct.new(:text, :prints, :what, keyword_init: true)

    module_function

    def read(name, bytes)
      bytes = bytes.b
      raise ArgumentError, "that's empty" if bytes.empty?
      raise ArgumentError, "that's more than #{LIMIT / 1024 / 1024} MB" if bytes.bytesize > LIMIT

      if bytes.start_with?('%PDF') then Read.new(text: pdf(bytes), what: 'a PDF')
      elsif bytes.start_with?("PK\x03\x04".b) && (t = office(bytes)) then Read.new(text: t, what: 'an Office document')
      elsif email?(name, bytes) then email(bytes)
      elsif text?(bytes) then Read.new(text: words(bytes.byteslice(0, TEXT_LIMIT)), what: 'text')
      else Read.new(prints: prints(bytes), what: MAGIC.find { |k, _| bytes.start_with?(k) }&.last || 'a file')
      end
    end

    # What was found in it, as indicators, each once.
    def hits(read)
      own = (read.prints || []).map { |t, v, _| IOC::Hit.new(t, v, 0) }
      found = read.text ? IOC.extract(read.text) : []
      (own + (read.what == 'a PDF' ? whole(found) : found)).uniq { |h| [h.type, h.value] }
    end

    # A long name in a narrow column gets broken over lines, and a piece of it can look like a
    # domain of its own. When the whole one is in there too, the piece goes.
    def whole(hits)
      names = hits.select { |h| h.type == :domain }.map(&:value)
      hits.reject { |h| h.type == :domain && names.any? { |n| (i = n.index(h.value)) && i.positive? && n[i - 1] != '.' } }
    end

    def prints(bytes) = [[:sha256, Digest::SHA256.hexdigest(bytes)], [:sha1, Digest::SHA1.hexdigest(bytes)], [:md5, Digest::MD5.hexdigest(bytes)]]

    # Text has no zeros in it, unless Windows saved it two bytes to a letter.
    def text?(bytes)
      head = bytes.byteslice(0, 8192)
      wide?(head) || (!head.include?("\0") && head.count("\x01-\x08\x0e-\x1a\x1c-\x1f") < head.bytesize / 50.0)
    end

    def wide?(head) = head.start_with?("\xFF\xFE".b, "\xFE\xFF".b)

    def words(bytes, set = nil)
      return bytes.dup.force_encoding(bytes.start_with?("\xFF\xFE".b) ? 'UTF-16LE' : 'UTF-16BE').encode('UTF-8', invalid: :replace, undef: :replace, replace: ' ') if wide?(bytes)

      s = bytes.dup.force_encoding('UTF-8')
      return s if s.valid_encoding?

      known = Encoding.find(set) rescue Encoding::WINDOWS_1252
      bytes.dup.force_encoding(known.ascii_compatible? ? known : Encoding::WINDOWS_1252).encode('UTF-8', invalid: :replace, undef: :replace, replace: ' ')
    end

    # pdftotext does the reading, with a time limit, since PDFs can be made to choke things.
    def pdf(bytes)
      out, st = Open3.capture2('timeout', '30', 'pdftotext', '-q', '-enc', 'UTF-8', '-l', '400', '-', '-', stdin_data: bytes, binmode: true, err: File::NULL)
      raise ArgumentError, "couldn't get any text out of that PDF, it may only hold pictures" if !st.success? || out.strip.empty?

      # Long hashes and URLs get broken over lines in narrow columns.
      t = words(out.byteslice(0, TEXT_LIMIT))
      t + "\n" + t.scan(/\b\h{16,}-?\n\s*\h{4,}\b/).map { |m| m.gsub(/-?\n\s*/, '') }.join("\n")
    rescue Errno::ENOENT
      raise ArgumentError, 'reading PDFs needs pdftotext (the poppler package)'
    end

    # Word, Excel and PowerPoint are zips of XML. nil when it's some other zip.
    def office(bytes)
      Tempfile.create('scout', binmode: true) do |f|
        f.write(bytes)
        f.flush
        list, st = Open3.capture2('timeout', '10', 'bsdtar', '-tf', f.path, err: File::NULL)
        parts = list.lines.map(&:chomp).grep(%r{\A(?:word/(?:document|footnotes|comments|_rels/document\.xml)|xl/(?:sharedStrings|worksheets/sheet\d+)|ppt/slides/slide\d+)[\w.]*\.(?:xml|rels)\z}).first(80)
        return unless st.success? && list.include?('[Content_Types].xml') && parts.any?

        out = IO.popen(['timeout', '20', 'bsdtar', '-xOf', f.path, *parts], 'rb', err: File::NULL) { |io| io.read(TEXT_LIMIT) }.to_s
        xml = words(out)
        # Where its links go is kept apart from the words that are linked.
        CGI.unescapeHTML(xml.scan(/Target="([^"]+)"/).join("\n") + "\n" + xml.gsub(%r{</(?:w:p|a:p|si|row|c)>}, "\n").gsub(/<[^>]+>/, ''))
      end
    rescue Errno::ENOENT
      nil
    end

    # ---- email ----

    def email?(name, bytes)
      head = bytes.byteslice(0, 16_384)
      name.to_s.downcase.end_with?('.eml') || (head.match?(/^Received: /) && head.match?(/^(?:Message-ID|From): /i))
    end

    # The headers and the body as text, with every attachment hashed. Nothing in it is fetched.
    def email(bytes)
      out = +''
      files = []
      part(bytes, out, files, 0)
      Read.new(text: out, prints: files, what: files.empty? ? 'an email' : "an email with #{files.size} #{files.size == 1 ? 'attachment' : 'attachments'}")
    end

    def part(bytes, out, files, depth)
      return if depth > 6 || files.size > 50

      head, body = bytes.split(/\r?\n\r?\n/, 2)
      head = words(head.to_s).gsub(/\r?\n[ \t]+/, ' ')
      out << decoded(head) << "\n\n" if depth.zero? || head.match?(/^Subject:/i)
      type = head[/^Content-Type:\s*([^;\r\n]+)/i, 1].to_s.strip.downcase
      if type.start_with?('multipart/') && (line = head[/boundary="?([^";\r\n]+)"?/i, 1])
        return body.to_s.split(/^--#{Regexp.escape(line).b}(?:--)?[ \t]*\r?\n?/n).drop(1).each { |p| part(p, out, files, depth + 1) unless p.strip.empty? }
      end
      return part(body.to_s, out, files, depth + 1) if type == 'message/rfc822'

      raw = case head[/^Content-Transfer-Encoding:\s*(\S+)/i, 1].to_s.downcase
            when 'base64' then body.to_s.unpack1('m')
            when 'quoted-printable' then body.to_s.unpack1('M')
            else body.to_s
            end
      named = decoded(head)[/(?:file)?name\*?="?(?:UTF-8'')?([^";\r\n]+)"?/i, 1]
      if named || !(type.empty? || type.start_with?('text/'))
        name = Text.clean(named || 'unnamed')
        files << [:sha256, Digest::SHA256.hexdigest(raw), name]
        out << "\nattachment #{name}\n"
      else
        t = words(raw.byteslice(0, TEXT_LIMIT), head[/charset="?([\w-]+)/i, 1])
        t = CGI.unescapeHTML(t.gsub(/(?:href|src|action)\s*=\s*["']?([^"'\s>]+)/i) { " #{Regexp.last_match(1)} " }) if type == 'text/html'
        out << t << "\n"
      end
    end

    # =?UTF-8?B?...?= in a header.
    def decoded(head)
      head.gsub(/=\?([\w-]+)\?([bq])\?([^?]*)\?=/i) do
        set, way, text = Regexp.last_match.captures
        words(way.casecmp?('b') ? text.unpack1('m') : text.tr('_', ' ').unpack1('M'), set)
      end
    end
  end
end
