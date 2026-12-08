# frozen_string_literal: true

require "json"
require "net/http"

module Trellis
  module Zitadel
    # The issuer's signing keys (JWKS), shared by every verifier in the process.
    # Taken from Sage's verifier, the strictest of the nine copies:
    #
    # - Fresh for TTL. Past it, one thread refreshes while the others keep
    #   serving the set they have (stale-while-revalidate); only a cold start
    #   with no set at all waits.
    # - A token naming a key we don't have refetches, but at most once per
    #   UNKNOWN_KID_INTERVAL: the endpoints are public, and a forged token with a
    #   made-up kid must not turn every request into a call to Zitadel.
    # - A failed fetch keeps the old set and serves it. With no set, it raises
    #   Unavailable, and is retried no sooner than RETRY_AFTER.
    # - Single-flight: one fetch at a time per process. Timeouts are short and
    #   Net::HTTP's silent retry is off, so the worst case on the auth path is
    #   OPEN_TIMEOUT + READ_TIMEOUT.
    # - A forked child (Puma workers) starts with an empty cache rather than
    #   sharing state it can't lock.
    class KeySet
      TTL = 300
      UNKNOWN_KID_INTERVAL = 5
      # While a just-minted key is being waited for (TokenVerifier), refetch
      # this often instead; the wait itself is bounded.
      POLL_INTERVAL = 0.5
      MIN_REFRESH_INTERVAL = 30
      RETRY_AFTER = 5
      OPEN_TIMEOUT = 2
      READ_TIMEOUT = 3

      # The process-wide set for +uri+.
      def self.for(uri, logger: Zitadel.default_logger)
        @registry_mutex.synchronize do
          reset_after_fork!
          @registry[uri] ||= new(uri, logger: logger)
        end
      end

      def self.reset!
        @registry_mutex.synchronize { @registry.clear }
      end

      @registry = {}
      @registry_mutex = Mutex.new
      @pid = Process.pid

      def self.reset_after_fork!
        return if @pid == Process.pid

        @registry.clear
        @pid = Process.pid
      end
      private_class_method :reset_after_fork!

      attr_reader :uri

      # +fetcher+ returns a parsed JWKS hash; tests pass one. +clock+ returns
      # monotonic seconds.
      def initialize(uri, logger: Zitadel.default_logger, fetcher: nil, clock: nil)
        @uri = uri
        @logger = logger
        @fetcher = fetcher || method(:download)
        @clock = clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
        @state = nil # { jwks:, fetched_at:, attempted_at: }
        @state_mutex = Mutex.new
        @fetch_mutex = Mutex.new
      end

      # The key set. +refresh: true+ asks for a refetch because a token named
      # a key this set lacks; it happens only if one hasn't just been tried
      # (+refresh: :poll+, the shorter POLL_INTERVAL).
      def keys(refresh: false)
        entry = current
        return entry[:jwks] if entry&.dig(:jwks) && !fetch_due?(entry, refresh)
        return revalidate(entry, refresh) if entry&.dig(:jwks)

        @fetch_mutex.synchronize do
          latest = current
          changed = latest && latest[:attempted_at] != entry&.dig(:attempted_at)
          return latest&.dig(:jwks) || raise(Unavailable, "JWKS unavailable") if changed || !fetch_due?(latest, refresh)

          fetch_into(latest)
        end
      end

      # Tests and consoles: put a set in place, optionally +age+ seconds old.
      def put(jwks, age: 0)
        at = now - age
        write(jwks: jwks, fetched_at: at, attempted_at: at)
      end

      def clear = @state_mutex.synchronize { @state = nil }

      private

      def revalidate(stale, refresh)
        return stale[:jwks] unless @fetch_mutex.try_lock

        begin
          latest = current
          fetch_due?(latest, refresh) ? fetch_into(latest) : latest[:jwks]
        ensure
          @fetch_mutex.unlock
        end
      end

      def fetch_due?(entry, refresh)
        return true if entry.nil?

        since_attempt = now - entry[:attempted_at]
        return since_attempt >= RETRY_AFTER if entry[:jwks].nil?
        return since_attempt >= (refresh == :poll ? POLL_INTERVAL : UNKNOWN_KID_INTERVAL) if refresh

        now - entry[:fetched_at] >= TTL && since_attempt >= MIN_REFRESH_INTERVAL
      end

      def fetch_into(previous)
        jwks = @fetcher.call
        raise Error, "JWKS has no keys array" unless jwks.is_a?(Hash) && jwks["keys"].is_a?(Array)

        write(jwks: jwks, fetched_at: now, attempted_at: now)
        @logger.info("zitadel.jwks fetch ok keys=#{jwks['keys'].size}")
        jwks
      rescue Error => e
        write(jwks: previous&.dig(:jwks), fetched_at: previous&.dig(:fetched_at), attempted_at: now)
        @logger.warn("zitadel.jwks fetch failed stale=#{previous&.dig(:jwks) ? 'served' : 'none'} error=#{e.message}")
        previous&.dig(:jwks) || raise(Unavailable, e.message)
      end

      def download
        target = URI(@uri)
        response = Net::HTTP.start(target.host, target.port, use_ssl: target.scheme == "https",
                                   open_timeout: OPEN_TIMEOUT, read_timeout: READ_TIMEOUT, max_retries: 0) do |http|
          http.get(target.request_uri)
        end
        raise Error, "JWKS fetch failed: HTTP #{response.code}" unless response.is_a?(Net::HTTPSuccess)

        JSON.parse(response.body)
      rescue JSON::ParserError => e
        raise Error, "JWKS parse failed: #{e.message}"
      rescue Error
        raise
      rescue StandardError, Timeout::Error => e
        raise Error, "JWKS unreachable: #{e.class}"
      end

      def current = @state_mutex.synchronize { @state }
      def write(entry) = @state_mutex.synchronize { @state = entry }
      def now = @clock.call
    end
  end
end
