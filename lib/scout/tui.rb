# frozen_string_literal: true

require 'io/console'
require_relative 'text'

module Scout
  # Colors: purple and pink on whatever background the terminal already has.
  module Style
    COLORS = {
      purple: 0xb8a6d9, pink: 0xe0a5c3, dim: 0x9a92a9, faint: 0x6a6379, green: 0x9fc7aa,
      gold: 0xd9c08f, blue: 0xa3b8dd, red: 0xdd9aa2, text: nil
    }.freeze
    PICKED = 0x37313f

    module_function

    def on? = $stdout.tty? && ENV['NO_COLOR'].to_s.empty?

    def paint(str, color = nil, bold: false, bg: nil)
      return str unless on?

      codes = []
      codes << 1 if bold
      codes << rgb(38, COLORS.fetch(color)) if color && COLORS.fetch(color)
      codes << rgb(48, bg) if bg
      codes.empty? ? str : "\e[#{codes.join(';')}m#{str}\e[0m"
    end

    def rgb(kind, c) = "#{kind};2;#{(c >> 16) & 255};#{(c >> 8) & 255};#{c & 255}"

    def strip(str) = str.gsub(/\e\[[0-9;]*m/, '')
  end

  # The clipboard, whichever tool the desktop has.
  module Clipboard
    PICTURE = [%w[wl-copy --type image/png], %w[xclip -selection clipboard -t image/png]].freeze
    COPY = [%w[wl-copy], %w[xclip -selection clipboard], %w[pbcopy]].freeze
    PASTE = [%w[wl-paste --no-newline --type text], %w[xclip -selection clipboard -o], %w[pbpaste]].freeze

    module_function

    def tool(list)
      list.find { |cmd| ENV['PATH'].to_s.split(':').any? { |d| File.executable?(File.join(d, cmd[0])) } }
    end

    def copy(text) = put(COPY, text)
    def picture(bytes) = put(PICTURE, bytes)

    def put(tools, what)
      cmd = tool(tools) or return false
      IO.popen(cmd, 'wb', out: File::NULL, err: File::NULL) { |io| io.write(what) }
      $?.success?
    rescue SystemCallError
      false
    end

    def paste
      cmd = tool(PASTE) or return ''
      IO.popen(cmd, err: File::NULL, &:read).to_s
    rescue SystemCallError
      ''
    end
  end

  # The terminal in raw mode: keys in, lines out, only the lines that changed.
  class Tui
    KEYS = {
      '[A' => :up, '[B' => :down, '[C' => :right, '[D' => :left, 'OA' => :up, 'OB' => :down, 'OC' => :right, 'OD' => :left,
      '[H' => :home, '[F' => :end, '[1~' => :home, '[4~' => :end, '[5~' => :pageup, '[6~' => :pagedown, '[Z' => :backtab
    }.freeze

    # Runs the block with the terminal ours, and always gives it back.
    def self.open
      raise 'this needs a terminal (give scout something to look up and it prints instead)' unless $stdin.tty? && $stdout.tty?

      tui = new
      state = `stty -g`.chomp
      begin
        $stdin.raw!
        $stdout.write("\e[?1049h\e[?25l\e[?2004h\e[2J")
        $stdout.flush
        yield tui
      ensure
        $stdout.write("\e[?2004l\e[0m\e[?25h\e[?1049l")
        $stdout.flush
        system('stty', state)
      end
    end

    def initialize
      @buf = +''.b
      @last = []
    end

    # [columns, rows]
    def size
      rows, cols = $stdout.winsize
      [cols.positive? ? cols : 80, rows.positive? ? rows : 24]
    end

    def forget = @last = []

    def draw(lines)
      sz = size
      if sz != @size
        @size = sz
        @last = []
      end
      out = +''
      lines.each_with_index { |l, y| out << "\e[#{y + 1};1H#{l}\e[0m\e[K" unless @last[y] == l }
      out << "\e[#{lines.size + 1};1H\e[J" if @last.size > lines.size
      @last = lines
      return if out.empty?

      # Synchronized update, so a frame lands whole on terminals that know how.
      $stdout.write("\e[?2026h#{out}\e[?2026l")
      $stdout.flush
    end

    # What was pressed in the next `wait` seconds: symbols, characters, or [:paste, text].
    def keys(wait = 0.15)
      return [] unless $stdin.wait_readable(wait)

      begin
        loop { @buf << $stdin.read_nonblock(65_536) }
      rescue IO::WaitReadable, EOFError
        nil
      end
      out, @buf = self.class.parse(@buf)
      out
    end

    # Splits raw input into keys; what's left over is the start of something still arriving.
    def self.parse(raw)
      out = []
      b = raw.dup.force_encoding(Encoding::BINARY)
      until b.empty?
        if b.start_with?("\e[200~".b)
          stop = b.index("\e[201~".b)
          return [out, b] unless stop

          out << [:paste, b[6...stop].force_encoding(Encoding::UTF_8).scrub(' ').gsub(/\r\n?/, "\n")]
          b = b[(stop + 6)..]
        elsif (m = b.match(/\A\e((?:\[[0-9;]*[A-Za-z~])|(?:O[A-Z]))/n))
          key = KEYS[m[1]]
          out << key if key
          b = m.post_match
        elsif b.start_with?("\e".b)
          out << :escape
          b = b[1..]
        else
          ch = b[0]
          size = case ch.ord when 0xc0..0xdf then 2 when 0xe0..0xef then 3 when 0xf0..0xf7 then 4 else 1 end
          return [out, b] if b.bytesize < size

          out << { "\r" => :enter, "\n" => :enter, "\t" => :tab, "\x03" => :interrupt, "\x7f" => :backspace }
                 .fetch(ch) { b[0, size].force_encoding(Encoding::UTF_8).scrub('?') }
          b = b[size..]
        end
      end
      [out, b]
    end
  end

  # A box with a title in its top edge; the body lines are already cut to width.
  module Box
    module_function

    def draw(title, body, cols, rows, focused: false, right: '')
      edge = focused ? :pink : :faint
      return Array.new(rows) { ' ' * cols } if cols < 8 || rows < 3

      right = Text.fit(right, [cols - 8 - Text.width(title), 0].max)
      name = Text.fit(title, cols - 6)
      fill = cols - 5 - Text.width(name) - (right.empty? ? 0 : Text.width(right) + 2)
      top = Style.paint("\u256d\u2500 ", edge) + Style.paint(name, focused ? :pink : :purple, bold: true) +
            Style.paint(" #{"\u2500" * [fill, 0].max}", edge) + (right.empty? ? '' : Style.paint(" #{right} ", :dim)) + Style.paint("\u256e", edge)
      side = Style.paint("\u2502", edge)
      middle = Array.new(rows - 2) { |i| "#{side}#{body[i] || ' ' * (cols - 2)}#{side}" }
      [top, *middle, Style.paint("\u2570#{"\u2500" * (cols - 2)}\u256f", edge)]
    end
  end
end
