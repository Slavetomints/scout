# frozen_string_literal: true

# The drawing layer: a canvas of colored pixels, a tiny pixel font, and a terminal that
# shows the canvas two pixels to a cell (an upper half block, the top pixel as foreground
# and the bottom as background), redrawing only the cells that changed.

require 'io/console'

module Swim
  # Colors are 0xRRGGBB integers.
  module Color
    module_function

    def mix(a, b, t)
      t = t.clamp(0.0, 1.0)
      ar = (a >> 16) & 0xff
      ag = (a >> 8) & 0xff
      ab = a & 0xff
      br = (b >> 16) & 0xff
      bg = (b >> 8) & 0xff
      bb = b & 0xff
      ((ar + (br - ar) * t).round << 16) | ((ag + (bg - ag) * t).round << 8) | (ab + (bb - ab) * t).round
    end
  end

  # A small font, 3 to 5 pixels wide and 5 tall. '#' is ink.
  FONT = {
    'A' => %w[.#. #.# ### #.# #.#], 'B' => %w[##. #.# ##. #.# ##.], 'C' => %w[.## #.. #.. #.. .##],
    'D' => %w[##. #.# #.# #.# ##.], 'E' => %w[### #.. ##. #.. ###], 'F' => %w[### #.. ##. #.. #..],
    'G' => %w[.## #.. #.# #.# .##], 'H' => %w[#.# #.# ### #.# #.#], 'I' => %w[### .#. .#. .#. ###],
    'J' => %w[..# ..# ..# #.# .#.], 'K' => %w[#.# #.# ##. #.# #.#], 'L' => %w[#.. #.. #.. #.. ###],
    'M' => %w[#...# ##.## #.#.# #...# #...#], 'N' => %w[#..# ##.# #.## #..# #..#], 'O' => %w[.#. #.# #.# #.# .#.],
    'P' => %w[##. #.# ##. #.. #..], 'Q' => %w[.#. #.# #.# ##. .##], 'R' => %w[##. #.# ##. #.# #.#],
    'S' => %w[.## #.. .#. ..# ##.], 'T' => %w[### .#. .#. .#. .#.], 'U' => %w[#.# #.# #.# #.# ###],
    'V' => %w[#.# #.# #.# #.# .#.], 'W' => %w[#...# #...# #.#.# ##.## #...#], 'X' => %w[#.# #.# .#. #.# #.#],
    'Y' => %w[#.# #.# .#. .#. .#.], 'Z' => %w[### ..# .#. #.. ###],
    '0' => %w[### #.# #.# #.# ###], '1' => %w[.#. ##. .#. .#. ###], '2' => %w[##. ..# .#. #.. ###],
    '3' => %w[##. ..# .#. ..# ##.], '4' => %w[#.# #.# ### ..# ..#], '5' => %w[### #.. ##. ..# ##.],
    '6' => %w[.## #.. ### #.# ###], '7' => %w[### ..# .#. .#. .#.], '8' => %w[### #.# ### #.# ###],
    '9' => %w[### #.# ### ..# ##.], '!' => %w[# # # . #], '?' => %w[##. ..# .#. ... .#.],
    '.' => %w[. . . . #], ':' => %w[. # . # .], '-' => %w[... ... ### ... ...], "'" => %w[# # . . .],
    ' ' => %w[.. .. .. .. ..], '#' => %w[.#.#. ##### .#.#. ##### .#.#.]
  }.freeze

  # A grid of pixels to draw on.
  class Canvas
    attr_reader :w, :h, :px

    def initialize(w, h, fill = 0)
      @w = w
      @h = h
      @px = Array.new(w * h, fill)
    end

    def copy_from(other)
      @px.replace(other.px)
    end

    def clear(c)
      @px.fill(c)
    end

    def inside?(x, y)
      x >= 0 && y >= 0 && x < @w && y < @h
    end

    def get(x, y)
      x = x.round
      y = y.round
      inside?(x, y) ? @px[y * @w + x] : 0
    end

    def set(x, y, c)
      x = x.round
      y = y.round
      @px[y * @w + x] = c if inside?(x, y)
    end

    def blend(x, y, c, t)
      x = x.round
      y = y.round
      return unless inside?(x, y)

      i = y * @w + x
      @px[i] = Color.mix(@px[i], c, t)
    end

    # x1 and y1 are just past the box.
    def rect(x0, y0, x1, y1, c = nil, &blk)
      (y0.round...y1.round).each do |y|
        (x0.round...x1.round).each { |x| set(x, y, blk ? blk.call(x, y) : c) }
      end
    end

    def line(x0, y0, x1, y1, c)
      steps = [(x1 - x0).abs, (y1 - y0).abs].max.ceil
      steps = 1 if steps.zero?
      (0..steps).each { |k| set(x0 + (x1 - x0) * k / steps.to_f, y0 + (y1 - y0) * k / steps.to_f, c) }
    end

    def disc(cx, cy, rx, ry, c)
      ((cy - ry).floor..(cy + ry).ceil).each do |y|
        ((cx - rx).floor..(cx + rx).ceil).each do |x|
          set(x, y, c) if ((x - cx) / rx.to_f)**2 + ((y - cy) / ry.to_f)**2 <= 1.0
        end
      end
    end

    def text_width(str, scale = 1)
      str.upcase.chars.sum { |ch| (FONT[ch] || FONT[' '])[0].length * scale + scale } - scale
    end

    # Draws text with its top-left at (x, y); a shadow if given.
    def text(str, x, y, c, scale: 1, shadow: nil)
      text(str, x + scale, y + scale, shadow, scale: scale) if shadow
      cx = x
      str.upcase.chars.each do |ch|
        g = FONT[ch] || FONT[' ']
        g.each_with_index do |row, gy|
          row.chars.each_with_index do |bit, gx|
            next unless bit == '#'

            scale.times { |yy| scale.times { |xx| set(cx + gx * scale + xx, y + gy * scale + yy, c) } }
          end
        end
        cx += g[0].length * scale + scale
      end
    end

    def text_center(str, y, c, scale: 1, shadow: nil, cx: @w / 2)
      text(str, (cx - text_width(str, scale) / 2.0).round, y, c, scale: scale, shadow: shadow)
    end

    # The canvas as a binary PPM image, for looking at frames off the terminal.
    def to_ppm(path, zoom = 4)
      out = +"P6 #{@w * zoom} #{@h * zoom} 255\n"
      body = String.new(capacity: @w * @h * 3 * zoom * zoom, encoding: Encoding::BINARY)
      @h.times do |y|
        row = String.new(encoding: Encoding::BINARY)
        @w.times do |x|
          c = @px[y * @w + x]
          row << ([(c >> 16) & 0xff, (c >> 8) & 0xff, c & 0xff].pack('C3') * zoom)
        end
        zoom.times { body << row }
      end
      File.binwrite(path, out.b + body)
    end
  end

  # The terminal: raw keys in, the canvas out, with a couple of lines of text under it.
  class Terminal
    UPPER = "▀"

    def initialize(cw, ch, text_rows: 2)
      @cw = cw
      @ch = ch
      @text_rows = text_rows
      @prev = nil
      @prev_text = nil
      @size = nil
    end

    def start
      @io = IO.console
      raise 'This needs a real terminal to run in.' unless @io

      @io.raw!
      $stdout.write("\e[?1049h\e[?25l\e[2J")
      $stdout.flush
      at_exit { stop }
    end

    def stop
      return unless @io

      $stdout.write("\e[0m\e[?25h\e[?1049l")
      $stdout.flush
      @io.cooked!
      @io = nil
    end

    def rows_needed
      @ch / 2 + @text_rows
    end

    def size
      @io.winsize
    rescue StandardError
      [24, 80]
    end

    def big_enough?
      rows, cols = size
      rows >= rows_needed && cols >= @cw
    end

    # Keys pressed since the last call, as symbols or one-letter strings.
    def keys
      out = []
      buf = +''
      loop do
        buf << @io.read_nonblock(64)
      rescue IO::WaitReadable, EOFError
        break
      end
      until buf.empty?
        if buf.start_with?("\e[A") then out << :up; buf = buf[3..]
        elsif buf.start_with?("\e[B") then out << :down; buf = buf[3..]
        elsif buf.start_with?("\e[C") then out << :right; buf = buf[3..]
        elsif buf.start_with?("\e[D") then out << :left; buf = buf[3..]
        elsif buf.start_with?("\e") then out << :escape; buf = buf[1..]
        else
          ch = buf[0]
          buf = buf[1..]
          out << case ch
                 when ' ' then :space
                 when "\r", "\n" then :enter
                 when "\u0003" then :interrupt
                 else ch.downcase
                 end
        end
      end
      out
    end

    # Shows the canvas, centered, and the text lines under it. Only changed cells are sent.
    def show(canvas, lines = [])
      rows, cols = size
      if [rows, cols] != @size
        @size = [rows, cols]
        @prev = nil
        @prev_text = nil
        $stdout.write("\e[0m\e[2J")
      end
      unless big_enough?
        msg = "Make the window at least #{@cw} wide and #{rows_needed} tall (it's #{cols} by #{rows})."
        $stdout.write("\e[0m\e[2J\e[#{[rows / 2, 1].max};1H#{msg[0, cols]}")
        $stdout.flush
        @prev = nil
        return
      end
      top = [(rows - rows_needed) / 2, 0].max + 1
      left = [(cols - @cw) / 2, 0].max + 1
      out = +''
      cells = @ch / 2
      px = canvas.px
      w = canvas.w
      @prev ||= Array.new(w * cells, -1)
      cells.times do |r|
        run_start = nil
        last_fg = nil
        last_bg = nil
        w.times do |x|
          t = px[(r * 2) * w + x]
          b = px[(r * 2 + 1) * w + x]
          key = (t << 24) | b
          i = r * w + x
          if @prev[i] == key
            run_start = nil
            next
          end
          @prev[i] = key
          if run_start.nil?
            out << "\e[#{top + r};#{left + x}H"
            run_start = x
            last_fg = nil
            last_bg = nil
          end
          out << "\e[38;2;#{(t >> 16) & 0xff};#{(t >> 8) & 0xff};#{t & 0xff}m" if t != last_fg
          out << "\e[48;2;#{(b >> 16) & 0xff};#{(b >> 8) & 0xff};#{b & 0xff}m" if b != last_bg
          last_fg = t
          last_bg = b
          out << UPPER
        end
      end
      text = lines.first(@text_rows)
      if text != @prev_text
        @prev_text = text
        @text_rows.times do |k|
          line = text[k] || ''
          out << "\e[0m\e[#{top + cells + k};#{left}H\e[2K#{line}"
        end
      end
      return if out.empty?

      $stdout.write(out << "\e[0m")
      $stdout.flush
    end

    # Plain text on a cleared screen, for the card.
    def page(lines)
      @prev = nil
      @prev_text = nil
      rows, cols = size
      $stdout.write("\e[0m\e[2J")
      top = [(rows - lines.length) / 2, 1].max
      lines.each_with_index do |(str, color), k|
        plain = str.gsub(/\e\[[0-9;]*m/, '')
        col = [(cols - plain.length) / 2, 0].max + 1
        $stdout.write("\e[#{top + k};#{col}H#{color}#{str}\e[0m")
      end
      $stdout.flush
    end
  end
end
