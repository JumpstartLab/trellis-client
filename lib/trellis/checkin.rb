# frozen_string_literal: true

require "net/http"
require "uri"

module Trellis
  # Heartbeats for scheduled work — the dead man's switch half of monitoring.
  #
  # An error tracker only sees jobs that RUN and raise. It cannot see a job that
  # stopped running, or one that runs and quietly does nothing — a backup script
  # that exits 0 while uploading nothing is invisible to it, and stays invisible
  # for as long as nobody thinks to check.
  #
  # So the contract is inverted. The job says "I finished"; silence is the
  # alert. Call this at the END of the work, never at the start — a checkin at
  # the start reports that the job began, which is the thing that was never in
  # doubt.
  module Checkin
    TIMEOUT = 5 # seconds; a heartbeat must never hold up the work it reports on

    class << self
      # `Trellis.checkin(:nightly_backup)` looks up TRELLIS_CHECKIN_NIGHTLY_BACKUP
      # and pings it. No env var means no monitor is configured, which is a
      # no-op rather than an error — the same inert-by-default rule the error
      # reporting follows, so this is safe to add before the monitor exists.
      #
      # Returns true when the ping was accepted.
      def call(name)
        url = ENV[env_key(name)]
        return false if url.nil? || url.strip.empty?

        ping(url, env_key(name))
      end

      def env_key(name)
        "TRELLIS_CHECKIN_#{name.to_s.upcase.gsub(/[^A-Z0-9]+/, '_')}"
      end

      private

      # Never raises. A monitoring call that can break the job it monitors is a
      # liability, not a safeguard.
      #
      # POST, because GlitchTip's heartbeat endpoint answers anything else with
      # a 405. Uptime Kuma's push URLs take either.
      #
      # A refused ping is as loud as a failed one; a heartbeat nobody hears is
      # otherwise indistinguishable from a job that stopped.
      #
      # The failure line names the env var, never the URL: a ping URL usually
      # carries the monitor's secret key, and URI::InvalidURIError (among
      # others) quotes the whole URL in its message, which would put that key
      # in the app's logs.
      def ping(url, key)
        uri = URI.parse(url)
        response = Net::HTTP.start(uri.host, uri.port,
                                   use_ssl: uri.scheme == "https",
                                   open_timeout: TIMEOUT, read_timeout: TIMEOUT) do |http|
          # The type is set only because Net::HTTP warns, under -w, when it isn't.
          http.request(Net::HTTP::Post.new(uri, "Content-Type" => "application/x-www-form-urlencoded"))
        end
        return true if response.is_a?(Net::HTTPSuccess)

        warn "[trellis] checkin failed for #{key} (HTTP #{response.code})"
        false
      rescue StandardError => e
        # A URI error's message is nothing but the quoted (escaped) URL, so a
        # plain substitution can miss it; say only that the URL is malformed.
        detail = e.is_a?(URI::Error) ? "malformed URL" : e.message.gsub(url, "[#{key}]")
        warn "[trellis] checkin failed for #{key} (#{e.class}: #{detail})"
        false
      end
    end
  end
end
