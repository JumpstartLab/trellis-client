# frozen_string_literal: true

require "json"
require "net/http"
require "openssl"
require "time"
require "uri"

module Trellis
  # Whether each third-party credential an app depends on still works.
  #
  # /up says the app booted. It cannot say that a vendor revoked the token the
  # app uses: on 2026-12-07 Lightdash Cloud revoked every production token, and
  # every /up in the fleet stayed green. A deep check makes one cheap,
  # read-only call per credential, and when one fails it names the check, so
  # the alert points at the person who can replace that credential.
  #
  #   Trellis::DeepHealth.register(:lightdash) do
  #     Trellis::DeepHealth.get("#{ENV['LIGHTDASH_URL']}/api/v1/org",
  #                             headers: { "Authorization" => "ApiKey #{ENV['LIGHTDASH_API_KEY']}" })
  #   end
  #
  #   # config/routes.rb
  #   mount Trellis::DeepHealth.endpoint => "/up/deep"
  #
  # The checks run inside the app, with credentials that never leave it. The
  # endpoint is open, so what it shows is an allow-list: per check, ok and a
  # fixed class label, never an exception message or upstream text. This is
  # Manila's /v1/health/deep pattern (manila src/deep_health.js), in Ruby.
  module DeepHealth
    # The only words a failing check can show. Each points at a different fix:
    # a rejected token needs a new one, an unavailable vendor needs waiting out.
    CLASSES = %w[token_rejected unavailable timeout error].freeze

    NAME = /\A[a-z][a-z0-9_]{0,63}\z/

    # Raise these from a check to say how it failed. The message is never shown.
    class Failure < StandardError
      def self.label = "error"
    end

    class TokenRejected < Failure
      def self.label = "token_rejected"
    end

    class Unavailable < Failure
      def self.label = "unavailable"
    end

    class TimedOut < Failure
      def self.label = "timeout"
    end

    class << self
      def suite
        @suite ||= Suite.new
      end

      # Called at boot, from an initializer. The block runs on every deep check
      # that is not answered from the cache: it passes by returning truthy and
      # fails by returning false or raising. It must be cheap and send nothing.
      def register(name, &block)
        suite.register(name, &block)
      end

      # deadline: seconds the whole run may take. ttl: seconds a passing result
      # is reused. failure_ttl: seconds a failing one is, so traffic during an
      # outage does not call the vendor on every request.
      def configure(deadline: nil, ttl: nil, failure_ttl: nil)
        suite.deadline = deadline if deadline
        suite.ttl = ttl if ttl
        suite.failure_ttl = failure_ttl if failure_ttl
        suite
      end

      def endpoint
        Endpoint.new(suite)
      end

      # A GET that raises the right Failure for a non-2xx answer, for checks to
      # use. Redirects are not followed. Returns the response.
      def get(url, headers: {}, timeout: 5)
        uri = URI(url)
        response = Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https",
                                                       open_timeout: timeout, read_timeout: timeout,
                                                       write_timeout: timeout) do |http|
          request = Net::HTTP::Get.new(uri)
          headers.each { |key, value| request[key] = value }
          http.request(request)
        end
        raise_for_status(response)
        response
      end

      def raise_for_status(response)
        code = response.code.to_i
        return if (200..299).cover?(code)
        raise TokenRejected if [401, 403].include?(code)
        raise Unavailable if code == 429 || code >= 500

        raise Failure, "HTTP #{code}"
      end

      # An exception reduced to its label, by class alone: an exception's
      # message can quote a URL, a header or the upstream's own words.
      def classify(error)
        case error
        when Failure then error.class.label
        when ::Timeout::Error then "timeout" # includes Net::OpenTimeout and Net::ReadTimeout
        when SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError then "unavailable"
        else "error"
        end
      end
    end

    # The registered checks and the state that keeps them cheap. One run at a
    # time: a caller that arrives mid-run gets the last report rather than
    # parking a request thread, and waits only when there has been no run yet.
    class Suite
      PASSED = :passed
      attr_accessor :deadline, :ttl, :failure_ttl

      def initialize(deadline: 10, ttl: 60, failure_ttl: 120, clock: -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) })
        @deadline = deadline
        @ttl = ttl
        @failure_ttl = failure_ttl
        @clock = clock
        @checks = {}
        @lock = Mutex.new
        @last = nil
        @stragglers = []
      end

      def register(name, &block)
        name = name.to_s
        raise ArgumentError, "deep health check #{name.inspect} needs a block" unless block
        raise ArgumentError, "deep health check name must match #{NAME.inspect}" unless NAME.match?(name)
        raise ArgumentError, "deep health check #{name} is already registered" if @checks.key?(name)

        @checks[name] = block
        self
      end

      def names = @checks.keys

      # Forget the cached result, for tests and for an operator who has just
      # replaced a credential.
      def reset!
        @lock.synchronize { @last = nil }
      end

      # { ok:, checked_at:, cause:, checks: { name => { ok:, class: } } }
      def report
        permit_concurrent_loads do
          last = @last
          if @lock.try_lock
            begin
              refresh
            ensure
              @lock.unlock
            end
          elsif last
            last[:report]
          else
            @lock.synchronize { refresh }
          end
        end
      end

      # What an anonymous caller sees, built field by field from the report so
      # a field added to the report later stays private until added here.
      def open_view
        r = report
        checks = r[:checks].to_h do |name, c|
          [name, c[:ok] ? { ok: true } : { ok: false, class: CLASSES.include?(c[:class]) ? c[:class] : "error" }]
        end
        { ok: r[:ok] == true, checked_at: r[:checked_at], cause: r[:cause], checks: checks }
      end

      private

      def refresh
        return @last[:report] if fresh?

        # A check cut off at the last deadline may still be unwinding. Don't
        # start another beside it, for a while: the last report already says
        # it timed out. A thread that never dies is given up on, so a vendor
        # that recovers is not reported red until the next deploy.
        @stragglers.select! { |thread, killed_at| thread.alive? && @clock.call - killed_at < @failure_ttl * 3 }
        return @last[:report] if @last && @stragglers.any?

        report = begin
          run
        rescue StandardError => e
          warn "[trellis] deep health run failed (#{e.class})"
          { ok: false, checked_at: Time.now.utc.iso8601, cause: "deep_health", checks: {} }
        end
        @last = { at: @clock.call, report: report }
        report
      end

      def fresh?
        return false unless @last

        @clock.call - @last[:at] < (@last[:report][:ok] ? @ttl : @failure_ttl)
      end

      def run
        started = monotonic
        threads = @checks.map do |name, block|
          [name, Thread.new do
            Thread.current.report_on_exception = false
            Trellis::DeepHealth::Suite.attempt(block)
          end]
        end

        checks = {}
        threads.each do |name, thread|
          remaining = [@deadline - (monotonic - started), 0].max
          label = if thread.join(remaining)
                    # A thread killed from outside (a shutdown) has no value:
                    # that is a failure, never a pass.
                    thread.value || "error"
                  else
                    # Past the deadline: stop the call rather than leave it holding
                    # a socket open; remember the thread until it has unwound.
                    thread.kill
                    @stragglers << [thread, @clock.call]
                    "timeout"
                  end
          passed = label == PASSED
          checks[name] = passed ? { ok: true } : { ok: false, class: label }
          warn "[trellis] deep health: #{name} failed (#{label})" unless passed
        end

        failing = checks.find { |_name, c| !c[:ok] }
        { ok: failing.nil?, checked_at: Time.now.utc.iso8601, cause: failing&.first, checks: checks }
      end

      # PASSED when the check passed, its class label when it did not. Exceptions
      # are classified and dropped here; nothing of them travels further.
      def self.attempt(block)
        result = with_executor { block.call }
        if result.is_a?(Net::HTTPResponse)
          DeepHealth.raise_for_status(result)
        elsif !result
          raise Failure
        end
        PASSED
      rescue Exception => e # rubocop:disable Lint/RescueException -- a check must never take the endpoint down
        DeepHealth.classify(e)
      end

      # In a Rails app the check runs on its own thread, so give it the
      # executor (autoloading, connection handling) the way a job would get it.
      def self.with_executor(&block)
        if defined?(::Rails) && ::Rails.respond_to?(:application) && ::Rails.application
          ::Rails.application.executor.wrap(&block)
        else
          yield
        end
      end

      # The request thread waits on the check threads while holding Rails'
      # load interlock; let them autoload meanwhile, or development deadlocks.
      def permit_concurrent_loads(&block)
        if defined?(::ActiveSupport::Dependencies) && ::ActiveSupport::Dependencies.respond_to?(:interlock)
          ::ActiveSupport::Dependencies.interlock.permit_concurrent_loads(&block)
        else
          yield
        end
      end

      def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    # The Rack app behind /up/deep: 200 when every check passes, 503 otherwise.
    class Endpoint
      HEADERS = { "content-type" => "application/json", "cache-control" => "no-store" }.freeze

      def initialize(suite)
        @suite = suite
      end

      def call(env)
        method = env["REQUEST_METHOD"]
        unless %w[GET HEAD].include?(method)
          return [405, { "allow" => "GET, HEAD", "content-type" => "text/plain" }, ["method not allowed\n"]]
        end

        view = @suite.open_view
        [view[:ok] ? 200 : 503, HEADERS.dup, method == "HEAD" ? [] : [JSON.generate(view)]]
      rescue StandardError => e
        warn "[trellis] deep health endpoint failed (#{e.class})"
        body = JSON.generate(ok: false, checked_at: Time.now.utc.iso8601, cause: "deep_health", checks: {})
        [503, HEADERS.dup, method == "HEAD" ? [] : [body]]
      end
    end
  end
end
