# frozen_string_literal: true

module Scout
  # Text that came from somewhere else, made safe to print and cut to fit. Half of what comes back
  # was written by criminals, so nothing reaches the terminal with its control codes on.
  module Text
    WIDE = /[\u1100-\u115f\u2e80-\u303e\u3041-\u33ff\u3400-\u4dbf\u4e00-\u9fff\ua000-\ua4cf\uac00-\ud7a3\uf900-\ufaff\ufe30-\ufe6f\uff00-\uff60\uffe0-\uffe6\u{1f300}-\u{1faff}\u{20000}-\u{3fffd}]/
    ZERO = /[\u0300-\u036f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufe00-\ufe0f\ufeff]/

    module_function

    # One clean line: valid UTF-8, no escapes or direction tricks, spaces collapsed.
    def clean(str)
      str.to_s.dup.force_encoding(Encoding::UTF_8).scrub('?')
         .gsub(/\e\[[0-9;?]*[ -\/]*[@-~]/, '').gsub(/\e\][^\a\e]*(?:\a|\e\\)?/, '')
         .gsub(/[\u0000-\u001f\u007f-\u009f]/, ' ').gsub(ZERO, '').gsub(/\s+/, ' ').strip
    end

    def width(str)
      str.gsub(ZERO, '').each_char.sum { |c| c.match?(WIDE) ? 2 : 1 }
    end

    # Cut to `cols` columns, with an ellipsis when something was lost.
    def fit(str, cols)
      return '' if cols <= 0
      return str if width(str) <= cols

      out = +''
      used = 0
      str.each_char do |c|
        w = width(c)
        break if used + w > cols - 1

        out << c
        used += w
      end
      "#{out.rstrip}\u2026"
    end

    # Broken into lines of `cols` columns, at spaces where there are any.
    def wrap(str, cols)
      lines = ['']
      str.split(/(?<=\s)/).each do |word|
        lines << '' if width(lines.last) + width(word.rstrip) > cols && !lines.last.empty?
        while width(word) > cols && width(word.rstrip) > cols
          cut = +''
          cut << word[cut.length] while cut.length < word.length && width(cut + word[cut.length]) <= cols
          lines[-1] = cut
          lines << ''
          word = word[cut.length..]
        end
        lines[-1] += word
      end
      lines.map(&:rstrip)
    end

    def pad(str, cols)
      s = fit(str, cols)
      s + ' ' * [cols - width(s), 0].max
    end

    # How long ago, short: "4m", "3h", "2d".
    def ago(time, now = Time.now)
      s = (now - time).to_i
      return 'now' if s < 60
      return "#{s / 60}m" if s < 3600
      return "#{s / 3600}h" if s < 86_400

      "#{s / 86_400}d"
    end
  end
end
