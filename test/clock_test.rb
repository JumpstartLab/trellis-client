# frozen_string_literal: true

require "minitest/autorun"
require "trellis"

# The clock's promises: it fires at the right time in the right zone, once per
# slot; a failing run is reported and does not check in; a finished one does;
# and a slow run never overlaps itself.
class ClockTest < Minitest::Test
  DENVER = "America/Denver"

  def setup
    Trellis::Clock.reset!
    @checkins = []
    checkins = @checkins
    @original_checkin = Trellis.method(:checkin)
    swap(Trellis, :checkin, ->(name) { checkins << name; true })
  end

  def teardown
    swap(Trellis, :checkin, @original_checkin)
    Trellis::Clock.reset!
  end

  def utc(*args) = Time.utc(*args)

  # Swap a singleton method without Ruby's redefinition warning.
  def swap(object, name, body)
    verbose, $VERBOSE = $VERBOSE, nil
    object.define_singleton_method(name, body)
  ensure
    $VERBOSE = verbose
  end

  def task(**options, &block)
    Trellis::Clock.schedule(:job, start: false, **options, &(block || -> {}))
  end

  def test_parse_accepts_the_shapes_the_fleet_uses
    slots = Trellis::Clock.parse("wed 13:00, daily 18:30, weekdays 9:05, Friday 16:00")
    assert_equal [[3], 13, 0], slots[0].to_a
    assert_equal [(0..6).to_a, 18, 30], slots[1].to_a
    assert_equal [[1, 2, 3, 4, 5], 9, 5], slots[2].to_a
    assert_equal [[5], 16, 0], slots[3].to_a
  end

  def test_parse_rejects_anything_it_cannot_be_sure_of
    ["", "wed", "wed 25:00", "wed 13:60", "weds 13:00", "someday 9:00", "wed 13:00, nope"].each do |text|
      assert_nil Trellis::Clock.parse(text), "#{text.inspect} should not parse"
    end
  end

  def test_a_bad_schedule_fails_at_boot_not_silently
    assert_raises(ArgumentError) { task(at: "wed at noon") }
    assert_raises(ArgumentError) { task(at: "wed 13:00", every: 60) }
    assert_raises(ArgumentError) { task }
    assert_raises(ArgumentError) { task(every: 0) }
    assert_raises(TZInfo::InvalidTimezoneIdentifier) { task(at: "wed 13:00", zone: "Mountain") }
  end

  def test_at_is_read_in_the_given_zone
    # Monday 2026-12-07 noon UTC is 5am in Denver (MST, UTC-7).
    t = Trellis::Clock::Task.new(:job, at: "wed 13:00", zone: DENVER, now: utc(2026, 12, 7, 12)) {}
    assert_equal utc(2026, 12, 9, 20), t.next_at
  end

  def test_the_zone_follows_daylight_saving
    # In July Denver is UTC-6, so the same slot is an hour earlier in UTC.
    t = Trellis::Clock::Task.new(:job, at: "wed 13:00", zone: DENVER, now: utc(2026, 7, 6, 12)) {}
    assert_equal utc(2026, 7, 8, 19), t.next_at
  end

  def test_a_slot_in_the_spring_forward_gap_is_skipped_that_day
    # 2:30am doesn't exist in Denver on 2027-03-14.
    t = Trellis::Clock::Task.new(:job, at: "daily 2:30", zone: DENVER, now: utc(2027, 3, 14, 0)) {}
    assert_equal utc(2027, 3, 15, 8, 30), t.next_at
  end

  def test_fires_once_per_slot_even_when_ticks_are_late
    runs = 0
    task(at: "daily 9:00", now: utc(2026, 12, 7, 8, 59)) { runs += 1 }

    Trellis::Clock.tick(utc(2026, 12, 7, 8, 59, 50), inline: true)
    assert_equal 0, runs
    Trellis::Clock.tick(utc(2026, 12, 7, 9, 0, 40), inline: true) # a late tick still fires
    Trellis::Clock.tick(utc(2026, 12, 7, 9, 1, 0), inline: true)  # and only once
    assert_equal 1, runs
    Trellis::Clock.tick(utc(2026, 12, 8, 9, 0, 5), inline: true)
    assert_equal 2, runs
  end

  def test_every_counts_from_registration_unless_asked_to_run_at_start
    start = utc(2026, 12, 7, 12)
    assert_equal start + 300, task(every: 300, now: start).next_at
    assert_equal start, Trellis::Clock.schedule(:other, start: false, every: 300, run_at_start: true, now: start) {}.next_at
  end

  def test_a_finished_run_checks_in_under_its_name
    task(every: 60, run_at_start: true) {}
    Trellis::Clock.tick(Time.now + 1, inline: true)
    assert_equal [:job], @checkins
  end

  def test_a_failed_run_is_reported_and_does_not_check_in
    reported = []
    original = Trellis::Clock.method(:report)
    swap(Trellis::Clock, :report, ->(error, name) { reported << [error.message, name] })
    task(every: 60, run_at_start: true) { raise "warehouse said no" }

    _out, err = capture_io { Trellis::Clock.tick(Time.now + 1, inline: true) }

    assert_empty @checkins, "a failed run must not tell the monitor it finished"
    assert_equal [["warehouse said no", :job]], reported
    assert_match(/schedule job failed \(RuntimeError: warehouse said no\)/, err)
  ensure
    swap(Trellis::Clock, :report, original)
  end

  def test_a_run_still_going_skips_its_next_slot
    gate = Queue.new
    runs = 0
    task(every: 60, run_at_start: true) { runs += 1; gate.pop }
    now = Time.now

    first = Trellis::Clock.tick(now) && Trellis::Clock.tasks[:job].instance_variable_get(:@running)
    _out, err = capture_io { Trellis::Clock.tick(now + 61) }
    gate << :go
    first.join

    assert_equal 1, runs
    assert_match(/still going; skipping/, err)
  end

  def test_one_failing_task_does_not_stop_the_others
    ran = []
    Trellis::Clock.schedule(:bad, start: false, every: 60, run_at_start: true) { raise "boom" }
    Trellis::Clock.schedule(:good, start: false, every: 60, run_at_start: true) { ran << :good }
    capture_io { Trellis::Clock.tick(Time.now + 1, inline: true) }
    assert_equal [:good], ran
    assert_equal [:good], @checkins
  end

  def test_scheduling_starts_one_clock_thread
    Trellis.schedule(:a, every: 3600) {}
    thread = Trellis::Clock.start!
    Trellis.schedule(:b, every: 3600) {}
    assert Trellis::Clock.running?
    assert_same thread, Trellis::Clock.start!
  end
end
