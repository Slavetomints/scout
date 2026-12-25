# frozen_string_literal: true

require 'minitest/autorun'
require 'tmpdir'
require_relative '../lib/scout/swim/game'

# Plays the game with nobody at the keys: a player with a given reaction time who reads the
# throw right some share of the time.
class SwimTest < Minitest::Test
  include Swim

  def play(seed, react:, lead: 5, reads: 1.0, draw: false)
    Dir.mktmpdir do |d|
      g = Game.new(rand: Random.new(seed), record: "#{d}/r.json")
      r = Random.new(seed + 1)
      c = Canvas.new(W, H)
      g.update(0.03, [:space])
      moved = slid = nil
      20_000.times do
        keys = []
        case g.state
        when :set
          moved = slid = nil
          keys << :right if g.instance_variable_get(:@lead) < lead
        when :kick, :windup, :thrown
          moved ||= g.instance_variable_get(:@since)
          now = g.instance_variable_get(:@time)
          wise = g.base < 2 || g.instance_variable_get(:@windup)
          keys << :space if wise && now - moved >= react
          side = g.instance_variable_get(:@side)
          if side && !slid
            slid = true
            keys << ((r.rand < reads ? -side : side).negative? ? :left : :right)
          end
        when :spin, :pickoff then keys << :left if g.instance_variable_get(:@time) - g.instance_variable_get(:@since) >= react
        end
        g.update(1 / 30.0, keys)
        g.draw(c) if draw
        return [g.steals, g.runs] if g.state == :over
      end
      flunk 'the game never ended'
    end
  end

  def average(**opts) = (0...40).sum { |s| play(s, **opts)[0] } / 40.0

  def test_quick_reading_players_do_better_and_nobody_is_perfect
    good = average(react: 0.2)
    slow = average(react: 0.42)
    guess = average(react: 0.2, reads: 0.0)
    asleep = average(react: 0.7)
    assert_operator good, :>, slow
    assert_operator good, :>, guess
    assert_operator slow, :>, asleep
    assert_includes 4..60, good
    assert_operator asleep, :<, 1
  end

  def test_home_can_be_stolen
    assert_operator (0...40).sum { |s| play(s, react: 0.27, lead: 6)[1] }, :>, 5
  end

  def test_it_can_be_drawn_all_the_way_through
    assert play(3, react: 0.25, draw: true)
  end
end
