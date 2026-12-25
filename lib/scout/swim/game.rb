# frozen_string_literal: true

require 'json'
require 'fileutils'
require_relative 'screen'
require_relative 'ballpark'

module Swim
  # Swim Move: steal second, steal third, steal home. Read the pitcher, take your jump, and
  # slide around the tag. Everything is timed in seconds and distances are canvas pixels.
  class Game
    SPEED = 19.0      # the runner, once going
    DIVE = 24.0       # and headfirst back to the bag
    THROW = 62.0      # the ball
    TAG = 0.08        # glove to runner
    SWIM = 0.18       # what sliding around the tag buys
    LEAD_MAX = 7
    NAMES = ['Lefty Mudd', 'Big Al Pruitt', 'Dutch Vance', 'Slim Tolliver', 'Whitey Krebs', 'Hoss Bellamy', 'Doc Farrow', 'Ox Lindqvist'].freeze
    SAY = {
      safe: ['Safe! Standing ovation.', 'Safe! The throw was there. You weren\'t.', 'Safe, and the bag\'s still shaking.'],
      swim: ['The swim move! He had you, and then he didn\'t.', 'Around the glove. How.', 'Tagged nothing but air.'],
      home: ['STOLE HOME. Absolutely filthy.', 'Home! Game 1, 2016, all over again.', 'He stole HOME. Fly it.'],
      out: ['Out. It was close.', 'Out by a step.', 'Got you that time.'],
      early: ['Too early. He stepped off and you were halfway there.'], picked: ['Picked off. That lead was greedy.'],
      back: ['Back in time.', 'Back safe, face full of dirt.'], held: ['He threw home. Take your lead again.'], off: ['He stepped off. Reset.']
    }.freeze

    attr_reader :state, :base, :runs, :steals, :outs, :line

    def self.play
      term = Terminal.new(W, H)
      term.start
      game = new
      canvas = Canvas.new(W, H)
      last = clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      loop do
        keys = term.keys
        break if keys.intersect?([:interrupt, :escape, 'q'])

        clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        game.update([clock - last, 0.1].min, keys)
        last = clock
        game.draw(canvas)
        term.show(canvas, game.words)
        spent = Process.clock_gettime(Process::CLOCK_MONOTONIC) - clock
        sleep([1 / 30.0 - spent, 0.001].max)
      end
    ensure
      term&.stop
    end

    def self.record_file = File.join(ENV['XDG_DATA_HOME'] || File.join(Dir.home, '.local', 'share'), 'scout', 'swim.json')

    def initialize(rand: Random.new, record: self.class.record_file)
      @rand = rand
      @record = record
      @best = (JSON.parse(File.read(record)) rescue { 'runs' => 0, 'steals' => 0 })
      @field = Canvas.new(W, H)
      Draw.ballpark(@field)
      @tick = 0
      @time = 0.0
      @cheer = 0.0
      reset
      @state = :title
    end

    def reset
      @runs = @steals = @outs = 0
      @arm = NAMES.sample(random: @rand)
      new_runner
    end

    def new_runner
      @base = 0
      take_sign
    end

    # He gets the sign, then comes set. From third he sometimes winds up, and that's your chance.
    def take_sign(say = nil)
      @state = :set
      @lead = 0.0
      @run = nil
      @ball = nil
      @slide = nil
      @side = nil
      @caught = nil
      @windup = @base == 2 && @rand.rand < 0.5
      @go_at = @time + 1.1 + @rand.rand(1.9)
      @line = say || (@windup ? "#{@arm} is going to the windup. He's forgotten about you." : ["#{@arm} checks the runner.", "#{@arm} comes set."].sample(random: @rand))
    end

    # Every run you score, they bring in somebody quicker.
    def pace = 0.95**@runs

    def from = BASES[@base == 0 ? 0 : @base]
    def bag = BASES[@base + 1]
    def path = Math.hypot(bag[0] - from[0], bag[1] - from[1])
    def dist(a, b) = Math.hypot(a[0] - b[0], a[1] - b[1])

    def spot(far = @run ? @run[:far] : @lead)
      t = (far / path).clamp(0, 1)
      [from[0] + (bag[0] - from[0]) * t, from[1] + (bag[1] - from[1]) * t]
    end

    def update(dt, keys)
      @time += dt
      @tick += 1
      @cheer = [@cheer - dt * 0.5, 0].max
      case @state
      when :title, :over
        return unless keys.intersect?(%i[space enter])

        reset
      when :set then set(keys)
      when :windup, :kick then pitch(dt, keys)
      when :thrown then thrown(dt, keys)
      when :spin, :pickoff then pickoff(dt, keys)
      when :called then finish if @time > @until
      end
    end

    def set(keys)
      keys.each do |k|
        @lead = (@lead + 1).clamp(0, LEAD_MAX) if [:right, 'l', 'd'].include?(k)
        @lead = (@lead - 1).clamp(0, LEAD_MAX) if [:left, 'h', 'a'].include?(k)
      end
      return call(:out, :early) if keys.include?(:space)
      return if @time < @go_at

      # A big lead makes him look over.
      roll = @rand.rand
      if !@windup && roll < 0.1 + @lead * 0.045 then start(:spin)
      elsif !@windup && roll > 0.93 then take_sign(SAY[:off].first)
      else start(@windup ? :windup : :kick)
      end
    end

    def start(state)
      @state = state
      @since = @time
      @pop = 0.3 + @rand.rand(0.16)
    end

    # Seconds from his first move to the ball in the catcher's glove.
    def delivery = (@windup ? 1.36 : 0.62) * pace

    def pitch(dt, keys)
      @run ||= { far: @lead, v: 0.0 } if keys.include?(:space)
      go(dt)
      t = @time - @since
      flight = 0.32 * pace
      @ball = { from: [61, 41], to: [60, 57], t: (t - delivery + flight) / flight } if t > delivery - flight
      @side ||= [-1, 1].sample(random: @rand) if @base == 2 && t > delivery - flight
      steer(keys)
      return if t < delivery
      return take_sign(SAY[:held].first) unless @run

      # Stealing home, the catcher already has it where you're going.
      @arrives = @base == 2 ? @since + delivery : @since + delivery + (@pop + dist(HOME, bag) / THROW) * pace
      @side ||= [-1, 1].sample(random: @rand)
      @state = :thrown
      judge
    end

    def go(dt)
      return unless @run

      @run[:v] = [@run[:v] + SPEED * dt / 0.2, SPEED].min
      @run[:far] = [@run[:far] + @run[:v] * dt, path].min
      @run[:in] ||= @time if @run[:far] >= path - 0.01
    end

    # Which way to slide, once you can see where the throw is tailing.
    def steer(keys)
      return unless @side && @run

      @slide = -1 if keys.include?(:left)
      @slide = 1 if keys.include?(:right)
    end

    def thrown(dt, keys)
      steer(keys)
      go(dt)
      off = @arrives - dist(HOME, bag) / THROW * pace
      @ball = { from: HOME, to: [bag[0] + @side * 3, bag[1] - 1], t: ((@time - off) / (@arrives - off)).clamp(0, 1), high: 4 } if @base != 2 && @time > off
      judge
    end

    # Nobody's out until you've got to the bag, and then it's the ball or you.
    def judge
      return unless @run && @run[:in]

      room = @slide.nil? ? -0.05 : @slide == @side ? -0.05 : SWIM
      due = @arrives + TAG
      if @run[:in] < due + [room, 0].min then call(:safe, @base == 2 ? :home : :safe)
      elsif room.positive? && @run[:in] < due + room then call(:safe, @base == 2 ? :home : :swim)
      else call(:out, :out)
      end
    end

    def pickoff(dt, keys)
      return call(:out, :early) if keys.include?(:space)

      @back = true if keys.intersect?([:left, 'h', 'a', :down])
      @lead = [@lead - DIVE * dt, 0].max if @back
      t = @time - @since
      throw_at = 0.24 * pace
      lands = throw_at + dist(MOUND, from) / (THROW * 1.05) * pace
      if t > throw_at
        @state = :pickoff
        @ball = { from: MOUND, to: from, t: ((t - throw_at) / (lands - throw_at)).clamp(0, 1), high: 1 }
      end
      return if t < lands + TAG

      safe = @lead <= 1.2
      @back = nil
      safe ? take_sign(SAY[:back].sample(random: @rand)) : call(:out, :picked)
    end

    def call(result, why)
      @state = :called
      @call = result
      @line = SAY[why].sample(random: @rand)
      @until = @time + (why == :home ? 2.6 : 1.7)
      @back = nil
      if result == :safe
        @steals += 1
        @runs += 1 if why == :home
        @cheer = why == :home ? 2.0 : 1.0
      else @outs += 1
      end
    end

    def finish
      if @call == :out
        return over if @outs >= 3

        new_runner
      elsif @base == 2
        @arm = (NAMES - [@arm]).sample(random: @rand)
        new_runner
      else
        @base += 1
        take_sign
      end
    end

    def over
      @state = :over
      @flag_from = @time
      better = [@runs, @steals] <=> [@best['runs'], @best['steals']]
      @line = @runs.positive? ? 'Cubs win. Fly the W.' : 'No runs tonight. There is always tomorrow.'
      return unless better == 1

      @line += ' New record.'
      @best = { 'runs' => @runs, 'steals' => @steals }
      FileUtils.mkdir_p(File.dirname(@record))
      File.write(@record, JSON.generate(@best))
    rescue SystemCallError
      nil
    end

    # ---- drawing ----

    def words
      pink = "\e[38;2;255;121;198m"
      dim = "\e[38;2;141;135;166m"
      keys = case @state
             when :title, :over then 'space to play, q to leave'
             when :set then 'right and left change your lead, space goes (not before he moves)'
             when :spin, :pickoff then 'LEFT, get back!'
             when :windup, :kick, :thrown then @run ? 'left or right to slide away from the glove' : 'SPACE, go!'
             else ''
             end
      best = "best: #{@best['runs']} runs, #{@best['steals']} steals"
      say = %i[title].include?(@state) ? 'Steal second. Steal third. Steal home.' : @line.to_s
      ["#{pink}#{say}", "#{dim}#{keys.ljust(W - best.length - 1)}#{best}"]
    end

    def draw(c)
      c.copy_from(@field)
      Draw.crowd(c, @tick / 2, @cheer)
      Draw.scoreboard(c, @runs, @steals, @outs, Time.now.strftime('%-l:%M'))
      Draw.flag(c, @runs.positive?, [(@time - @flag_from) * 2, 2].min) if @state == :over
      players(c)
      ball(c)
      banner(c)
    end

    def players(c)
      holding = @base
      cover = @run && @base < 2
      Draw.sprite(c, :fielder_ready, holding.zero? ? 86 : 91, holding.zero? ? 44 : 39)
      short = cover && @base.zero? ? [62 + (1 - run_part) * 6, 31 + (1 - run_part) * 3] : (holding == 1 && %i[spin pickoff].include?(@state) ? [62, 31] : [69, 35])
      third = @base == 1 && cover ? [35, 43] : holding == 2 ? [33, 44] : [30, 40]
      Draw.sprite(c, glove(0), *short.map(&:round))
      Draw.sprite(c, glove(1), *third.map(&:round))
      Draw.sprite(c, pitcher, 60, 44)
      Draw.sprite(c, :batter, 54, 60) unless @base == 2 && @run
      Draw.sprite(c, @state == :thrown ? :catcher_up : :catcher, 61, 62)
      runner(c)
    end

    def run_part = @run ? (@run[:far] / path).clamp(0, 1) : 0
    def glove(at) = @base == at && @side && @run ? (@side.negative? ? :fielder_glove_r : :fielder_glove_l) : :fielder_ready

    def pitcher
      t = @since ? @time - @since : 0
      case @state
      when :windup then t < 0.6 * pace ? :pitcher_windup : t < 0.95 * pace ? :pitcher_kick : :pitcher_throw
      when :kick then t < 0.3 * pace ? :pitcher_kick : :pitcher_throw
      when :spin, :pickoff then @base == 2 ? :pitcher_spin_left : :pitcher_spin
      when :thrown then :pitcher_throw
      else @windup ? :pitcher_stretch : :pitcher_set
      end
    end

    def runner(c)
      return if @state == :over

      x, y = spot
      left = bag[0] < from[0]
      name = if @state == :called && @call == :safe && @run then :runner_stand
             elsif @run && path - @run[:far] < 5 then @slide == 1 ? :runner_slide_r : :runner_slide_l
             elsif @run then (@tick / 3).even? ? :runner_a : :runner_b
             elsif @back then :runner_dive
             else @lead > 1 ? :runner_lead : :runner_stand
             end
      Draw.sprite(c, name, x.round, y.round, flip: name == :runner_dive ? left : false)
    end

    def ball(c)
      return unless @ball && !%i[called over title].include?(@state)

      t = @ball[:t].clamp(0, 1)
      x = @ball[:from][0] + (@ball[:to][0] - @ball[:from][0]) * t
      y = @ball[:from][1] + (@ball[:to][1] - @ball[:from][1]) * t
      c.blend(x, y + 1, 0x000000, 0.4)
      c.set(x, y - (@ball[:high] || 0) * 4 * t * (1 - t), 0xffffff)
    end

    def banner(c)
      case @state
      when :title
        c.text_center('SWIM MOVE', 22, 0xffffff, scale: 2, shadow: 0x1e3c96)
      when :called
        big, color = @call == :out ? ['OUT', 0xff5a4a] : @base == 2 ? ['HOME!', 0xffd24a] : ['SAFE!', 0xffffff]
        c.text_center(big, 21, color, scale: 2, shadow: 0x14286a)
      when :over
        c.text_center("#{@runs} #{@runs == 1 ? 'RUN' : 'RUNS'}  #{@steals} SB", 23, 0xffffff, scale: 2, shadow: 0x1e3c96)
      end
    end
  end
end
