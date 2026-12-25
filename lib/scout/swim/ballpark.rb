# frozen_string_literal: true

# The ballpark at night in October, seen from high behind home plate: the light towers, the
# bleachers, the old green scoreboard, the ivy on the outfield wall gone red, the field
# under the lights. The background is drawn once; the players and the ball each frame.

module Swim
  W = 120
  H = 64

  # Where things are on the canvas.
  HOME = [60.0, 58.0].freeze
  FIRST = [84.0, 44.0].freeze
  SECOND = [60.0, 30.0].freeze
  THIRD = [36.0, 44.0].freeze
  BASES = [FIRST, SECOND, THIRD, HOME].freeze
  MOUND = [60.0, 44.7].freeze

  PAL = {
    'r' => 0xc8302a, # their caps
    'R' => 0x9a2420,
    'g' => 0xa8aab4, # road grays
    'G' => 0x7a7c86,
    'f' => 0xe0b08a, # faces and hands
    'F' => 0x8a5a3a,
    'b' => 0x1e3c96, # our helmet and trim
    'B' => 0x14286a,
    'w' => 0xf4f4f0, # our home whites
    'W' => 0xc8ccd8,
    'k' => 0x202228, # catcher's gear, the ump
    'K' => 0x3a3c44,
    't' => 0xc89a5a, # the bat
    'm' => 0x6a4a2a, # mitts
    'n' => 0x2a2a30  # shoes
  }.freeze

  # The players, as little maps: one letter a pixel, '.' clear. Drawn with the bottom row
  # standing at the given point.
  SPRITES = {
    pitcher_set: %w[.r. .f. ggg gfg .g. g.g],
    pitcher_stretch: %w[.r. .f. ggg ggg .g. g.g],
    pitcher_kick: %w[.r. .f. ggg gg. .gg .g.],
    pitcher_throw: %w[.r.. .f.. gggf gg.. .g.. g..g],
    pitcher_spin: %w[r. f. gg gf g. gg],
    pitcher_spin_left: %w[.r .f gg fg .g gg],
    pitcher_windup: %w[.f. frf .f. ggg .g. g.g],
    pitcher_step: %w[.r. .f. ggg ggg g.. g.g],
    fielder: %w[.r. .f. ggg .g. g.g],
    fielder_ready: %w[.r. .f. ggg mgg g.g],
    fielder_glove_l: %w[.r.. .f.. gggm .g.. g.g.],
    fielder_glove_r: %w[..r. ..f. mggg ..g. .g.g],
    catcher: %w[.k. kkk Gkm G.G],
    catcher_up: %w[.k. .f. kkk kkm k.k],
    ump: %w[.K. .f. KKK KKK K.K],
    batter: %w[..t .bt .f. .w. .ww w.w],
    runner_stand: %w[.b. .f. www .w. w.w],
    runner_lead: %w[.b. .f. www w.w w..w],
    runner_a: %w[.b. .f. ww. .ww w..],
    runner_b: %w[.b. .f. .ww ww. ..w],
    runner_slide_l: %w[...bf www.. wwww.],
    runner_slide_r: %w[fb... ..www .wwww],
    runner_dive: %w[fbwww .wwww],
    tiny: %w[r g]
  }.freeze

  module Draw
    module_function

    def sprite(c, name, x, y, flip: false, tint: nil)
      art = SPRITES.fetch(name)
      h = art.length
      wd = art[0].length
      art.each_with_index do |row, ry|
        row.chars.each_with_index do |ch, rx|
          next if ch == '.'

          color = PAL.fetch(ch)
          color = Color.mix(color, tint[0], tint[1]) if tint
          px = flip ? x + (wd - 1 - rx) - wd / 2 : x + rx - wd / 2
          c.set(px, y - (h - 1) + ry, color)
        end
      end
    end

    def hash(x, y)
      h = ((x.to_i * 374_761_393) ^ (y.to_i * 668_265_263)) & 0xffffffff
      h = ((h ^ (h >> 13)) * 1_274_126_177) & 0xffffffff
      ((h ^ (h >> 16)) & 0xffffffff) / 4_294_967_296.0
    end

    # Feet on the field from a point on the canvas: x along the first-base line, y along
    # the third-base line, home at (0, 0) and the bases 90 feet apart.
    def feet(px, py)
      ax = (FIRST[0] - HOME[0]) / 90.0
      ay = (FIRST[1] - HOME[1]) / 90.0
      bx = (THIRD[0] - HOME[0]) / 90.0
      by = (THIRD[1] - HOME[1]) / 90.0
      dx = px - HOME[0]
      dy = py - HOME[1]
      det = ax * by - bx * ay
      [(dx * by - bx * dy) / det, (ax * dy - dx * ay) / det]
    end

    # The whole ballpark without the players.
    def ballpark(c)
      # The night sky, and the glow of the lights.
      c.rect(0, 0, W, H) { |_x, y| Color.mix(0x07091c, 0x1c1a3e, y / 14.0) }
      # The bleachers: a dark slope packed with people.
      (5...14).each do |y|
        (0...W).each do |x|
          next if x >= 40 && x < 80 && y < 13

          n = hash(x, y)
          col = if n < 0.18 then 0x1e3c96
                elsif n < 0.3 then 0xd8d8d8
                elsif n < 0.36 then 0xc8302a
                elsif n < 0.5 then 0x3a3040
                else 0x1a1626
                end
          c.set(x, y, Color.mix(col, 0x07091c, (13 - y) * 0.05))
        end
      end
      # The scoreboard: old green, a clock on top.
      c.rect(41, 1, 79, 13, 0x1f5a3a)
      c.rect(41, 1, 79, 2, 0x2a7a4e)
      c.rect(56, 0, 64, 1, 0x1f5a3a)
      c.rect(59, -1, 61, 0, 0xd8d8d8)
      # The light towers, banks of white, their glow over the stands.
      [[4, 0], [104, 0]].each do |lx, ly|
        c.rect(lx, ly, lx + 12, ly + 4) { |x, y| (x + y).even? ? 0xfffbe8 : 0xe8e0c0 }
        c.line(lx + 6, ly + 4, lx + 6, 13, 0x3a3c48)
      end
      # The ivy on the wall, red for October, with the brick showing through in places.
      (13...18).each do |y|
        (0...W).each do |x|
          n = hash(x * 3, y * 7)
          col = if n < 0.1 then 0x6a2a1e
                elsif n < 0.35 then 0xb8401e
                elsif n < 0.6 then 0xd8682a
                elsif n < 0.7 then 0x8a2a18
                elsif n < 0.74 then 0x4a6a2a
                else 0xa8361a
                end
          col = 0x5a2a1e if y == 13 && n < 0.5
          c.set(x, y, col)
        end
      end
      # The real numbers, foul pole to foul pole.
      { '355' => 3, '368' => 27, '400' => 55, '353' => 106 }.each { |feet, x| c.text(feet, x, 13, 0xf0e8d8) }
      c.text('368', 82, 13, 0xf0e8d8)
      # The warning track and the outfield, mowed in stripes.
      c.rect(0, 18, W, 20, 0x8a5a3a)
      (20...H).each do |y|
        (0...W).each do |x|
          fx, fy = feet(x, y)
          stripe = ((fx + fy) / 22).floor.even?
          grass = stripe ? 0x2e7e36 : 0x286e30
          grass = Color.mix(grass, 0x10301a, 0.25) if fx.negative? || fy.negative? # foul ground
          c.set(x, y, Color.mix(grass, 0xffffe8, [0, (y - 20) / 200.0].max))
        end
      end
      infield(c)
      # The backstop behind home.
      c.rect(0, 62, W, H) { |x, _y| x.even? ? 0x1a1c24 : 0x22242e }
      # Outfielders, small with distance.
      [[30, 24], [60, 22], [90, 24]].each { |x, y| sprite(c, :tiny, x, y) }
    end

    def infield(c)
      mx, my = feet(*MOUND)
      (20...62).each do |y|
        (0...W).each do |x|
          fx, fy = feet(x, y)
          fair = fx >= -2 && fy >= -2
          to_mound = Math.hypot(fx - mx, fy - my)
          on_grass = fx > 4 && fy > 4 && fx < 86 && fy < 86
          skin = fair && to_mound < 95 && !on_grass
          skin ||= Math.hypot(fx, fy) < 13 # round home plate
          skin ||= [[90, 0], [90, 90], [0, 90]].any? { |bx, by| Math.hypot(fx - bx, fy - by) < 7 }
          mound = to_mound < 9
          next unless skin || mound

          dirt = Draw.hash(x, y) < 0.3 ? 0xa8704a : 0xb87c52
          dirt = 0xc08a5c if mound
          c.set(x, y, dirt)
        end
      end
      # Chalk: the foul lines out to the wall, the batter's boxes.
      [FIRST, THIRD].each do |bx, by|
        dx = bx - HOME[0]
        dy = by - HOME[1]
        (0..400).each do |k|
          t = k / 100.0
          x = HOME[0] + dx * t
          y = HOME[1] + dy * t
          break if y < 18

          c.set(x, y, 0xf4f4ec)
        end
      end
      [[53, 57], [64, 57]].each do |bx, by|
        c.rect(bx, by, bx + 4, by + 1, 0xe8e8e0)
        c.rect(bx, by + 2, bx + 4, by + 3, 0xe8e8e0)
        c.set(bx, by + 1, 0xe8e8e0)
        c.set(bx + 3, by + 1, 0xe8e8e0)
      end
      # The rubber, the bases, home plate.
      c.rect(59, 44, 62, 45, 0xf8f8f0)
      [FIRST, SECOND, THIRD].each { |bx, by| c.rect(bx - 1, by - 1, bx + 1, by + 1, 0xffffff) }
      c.rect(59, 58, 62, 59, 0xffffff)
      c.set(60, 59, 0xffffff)
    end

    # Stars over the lights, and the crowd's flashbulbs.
    def crowd(c, tick, excitement)
      count = (2 + excitement * 14).round
      count.times do |k|
        x = (hash(tick + k * 31, k) * W).floor
        y = 5 + (hash(k, tick * 7) * 8).floor
        next if x >= 40 && x < 80 && y < 13

        c.set(x, y, 0xffffff)
      end
    end

    # The flag on the scoreboard's pole: white with a blue W for a win, blue with a white L.
    def flag(c, win, height)
      pole_top = 2 - height
      c.line(80, 12, 80, pole_top - 4, 0xd8d8d8)
      bg = win ? 0xf4f4f0 : 0x1e3c96
      fg = win ? 0x1e3c96 : 0xf4f4f0
      c.rect(81, pole_top - 4, 89, pole_top + 2, bg)
      c.text(win ? 'W' : 'L', win ? 83 : 84, pole_top - 4 + 1 - 1 + 0, fg) if height >= 0
    end

    # The scoreboard's numbers.
    def scoreboard(c, runs, steals, outs, clock)
      c.text(clock, 61 - c.text_width(clock) / 2, 1, 0xf0f0e8) if clock
      c.text("R #{runs}", 43, 7, 0xf0f0e8)
      c.text("SB #{steals}", 56, 7, 0xf0f0e8)
      3.times { |k| c.rect(70 + k * 3, 8, 72 + k * 3, 10, k < outs ? 0xff4a3a : 0x10301e) }
    end
  end
end
