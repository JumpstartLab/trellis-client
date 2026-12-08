# frozen_string_literal: true

require "date"
require "tzinfo"

module Trellis
  # Recurring work for an app that has no job scheduler: one thread, many tasks.
  #
  # Several apps grew the same hand-rolled loop: a thread that wakes every
  # minute, checks whether "wed 13:00" has arrived, runs something, and logs
  # any error to stdout. Each copy fails the same quiet ways: the error never
  # reaches the error tracker, nothing notices when the thread dies, and one
  # slow task holds up the rest. The clock does that loop once, with those
  # three fixed:
  #
  # - an error is reported to Sentry (when it's configured), not just logged
  # - a run that finishes calls Trellis.checkin(name), so a schedule that
  #   stops firing, for any reason, ends in an alert
  # - each run gets its own thread, and a task still running when its next
  #   slot comes skips that slot instead of piling up
  #
  #   Trellis.schedule(:weekly_report, at: "wed 13:00", zone: "America/Denver") { ... }
  #   Trellis.schedule(:poll_inbox, every: 300) { ... }
  #
  # Nothing is persisted. A restart across a firing time misses that run, and
  # the heartbeat is what tells you. An app that must never miss or repeat a run
  # keeps a guard of its own (a row per run, say) inside the block.
  #
  # The clock runs in whichever process calls schedule. Start it in one process
  # only, or every instance runs every task.
  module Clock
    TICK = 20 # seconds between checks; a run starts at most this late

    DAYS = %w[sun mon tue wed thu fri sat].freeze
    WEEKDAYS = (1..5).to_a.freeze

    # One parsed "<day> HH:MM": wdays is the list of weekdays it fires on.
    Slot = Struct.new(:wdays, :hour, :minute)

    class Task
      attr_reader :name, :next_at

      def initialize(name, at: nil, every: nil, zone: "UTC", run_at_start: false, now: Time.now, &block)
        raise ArgumentError, "schedule #{name}: needs a block" unless block
        raise ArgumentError, "schedule #{name}: give exactly one of at: or every:" unless at.nil? ^ every.nil?

        @name = name.to_sym
        @block = block
        @zone = TZInfo::Timezone.get(zone)
        if every
          @every = Integer(every)
          raise ArgumentError, "schedule #{name}: every: must be positive seconds" unless @every.positive?
        else
          @slots = Clock.parse(at) or
            raise ArgumentError, "schedule #{name}: #{at.inspect} is not \"<day|daily|weekdays> HH:MM[, ...]\""
        end
        @next_at = run_at_start ? now : following(now)
        @running = nil
      end

      def due?(now) = now >= @next_at

      def running? = @running&.alive? || false

      # Starts the run if it is due and the last one has finished. Returns the
      # run's thread (or true when inline), or nil when nothing started.
      def fire(now, inline: false)
        return unless due?(now)

        @next_at = following(now)
        if running?
          warn "[trellis] schedule #{@name}: the last run is still going; skipping this one"
          return
        end
        return run || true if inline

        @running = Thread.new { run }
      end

      # The first firing time strictly after `time`.
      def following(time)
        return time + @every if @every

        local = @zone.to_local(time)
        (0..7).each do |offset|
          day = local.to_date + offset
          @slots.each_with_object([]) do |slot, found|
            next unless slot.wdays.include?(day.wday)

            # On a fall-back day the earlier of the two clock times wins; a slot
            # inside a spring-forward gap doesn't exist that day and is skipped.
            candidate = @zone.local_time(day.year, day.month, day.day, slot.hour, slot.minute, 0, 0, true)
            found << candidate if candidate > time
          rescue TZInfo::PeriodNotFound
            next
          end.min&.then { |t| return t }
        end
        raise "schedule #{@name}: no firing time in the next week" # unreachable with valid slots
      end

      private

      def run
        wrap { @block.call }
        Trellis.checkin(@name)
      rescue StandardError => e
        warn "[trellis] schedule #{@name} failed (#{e.class}: #{e.message})"
        Clock.report(e, @name)
        nil
      end

      # Inside a Rails app, run as Rails runs a job: with the executor, so
      # database connections go back to the pool and code reloading is safe.
      def wrap(&block)
        if defined?(::Rails) && ::Rails.respond_to?(:application) && ::Rails.application
          ::Rails.application.executor.wrap(&block)
        else
          block.call
        end
      end
    end

    class << self
      def tasks = (@tasks ||= {})

      # Registers a task and starts the clock thread if it isn't running.
      # Registering the same name again replaces the task.
      def schedule(name, start: true, **options, &block)
        task = Task.new(name, **options, &block)
        mutex.synchronize { tasks[task.name] = task }
        start! if start
        task
      end

      # Starts every task that is due. The thread calls this; tests call it
      # with a fixed time and inline: true.
      def tick(now = Time.now, inline: false)
        tasks.values.each do |task|
          task.fire(now, inline: inline)
        rescue StandardError => e
          warn "[trellis] schedule #{task.name}: could not start (#{e.class}: #{e.message})"
        end
      end

      def start!
        mutex.synchronize do
          return @thread if @thread&.alive?

          @thread = Thread.new do
            loop do
              tick
              sleep TICK
            rescue StandardError => e # keep ticking whatever happens
              warn "[trellis] clock: #{e.class}: #{e.message}"
              sleep TICK
            end
          end
        end
      end

      def running? = @thread&.alive? || false

      def reset!
        @thread&.kill
        @thread = nil
        @tasks = {}
      end

      # "wed 13:00, daily 18:30, weekdays 9:00" -> slots, or nil if any part
      # doesn't parse. Days are three-letter or full English names.
      def parse(text)
        parts = text.to_s.split(",").map(&:strip).reject(&:empty?)
        return nil if parts.empty?

        slots = parts.map do |part|
          m = /\A([a-z]+)\s+(\d{1,2}):(\d{2})\z/i.match(part) or next
          hour = m[2].to_i
          minute = m[3].to_i
          next if hour > 23 || minute > 59

          wdays = case m[1].downcase
                  when "daily" then (0..6).to_a
                  when "weekdays" then WEEKDAYS
                  else
                    index = DAYS.index(m[1].downcase[0, 3])
                    next if index.nil? || !Date::DAYNAMES[index].downcase.start_with?(m[1].downcase)

                    [index]
                  end
          Slot.new(wdays, hour, minute)
        end
        slots.all? ? slots : nil
      end

      def report(error, name)
        return unless defined?(::Sentry) && ::Sentry.initialized?

        ::Sentry.with_scope do |scope|
          scope.set_tags(trellis_schedule: name.to_s)
          ::Sentry.capture_exception(error)
        end
      rescue StandardError
        nil # reporting must never take the clock down with it
      end

      private

      def mutex = (@mutex ||= Mutex.new)
    end
  end
end
