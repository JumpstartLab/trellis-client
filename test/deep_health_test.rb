# frozen_string_literal: true

require "minitest/autorun"
require "socket"
require "trellis"

# Every test here builds its own Suite and talks only to 127.0.0.1. Nothing
# points at a real vendor.
class TrellisDeepHealthTest < Minitest::Test
  SECRET = "sk-live-s3cr3t-value"

  def setup
    @now = 1000.0
    @suite = Trellis::DeepHealth::Suite.new(deadline: 1, ttl: 60, failure_ttl: 120, clock: -> { @now })
  end

  def view
    _out, _err = capture_io { @view = @suite.open_view }
    @view
  end

  def test_all_passing_is_ok_with_no_cause
    @suite.register(:lightdash) { true }
    @suite.register(:slack) { :ok }

    v = view
    assert_equal true, v[:ok]
    assert_nil v[:cause]
    assert_equal({ "lightdash" => { ok: true }, "slack" => { ok: true } }, v[:checks])
    assert_match(/\A\d{4}-\d\d-\d\dT/, v[:checked_at])
  end

  # The cause is the first failing check in the order the app registered them.
  def test_cause_names_the_first_failing_check
    @suite.register(:slack) { true }
    @suite.register(:lightdash) { raise Trellis::DeepHealth::TokenRejected }
    @suite.register(:litellm) { raise Trellis::DeepHealth::Unavailable }

    v = view
    assert_equal false, v[:ok]
    assert_equal "lightdash", v[:cause]
    assert_equal({ ok: false, class: "token_rejected" }, v[:checks]["lightdash"])
    assert_equal({ ok: false, class: "unavailable" }, v[:checks]["litellm"])
  end

  def test_exceptions_are_reduced_to_fixed_labels
    {
      Net::ReadTimeout.new => "timeout",
      Net::OpenTimeout.new => "timeout",
      Errno::ECONNREFUSED.new => "unavailable",
      SocketError.new("getaddrinfo") => "unavailable",
      OpenSSL::SSL::SSLError.new => "unavailable",
      RuntimeError.new("boom") => "error",
      NoMethodError.new("x") => "error"
    }.each do |error, label|
      assert_equal label, Trellis::DeepHealth.classify(error), error.class.name
    end
  end

  def test_false_or_nil_fails_as_error
    @suite.register(:a) { false }
    @suite.register(:b) { nil }

    assert_equal({ ok: false, class: "error" }, view[:checks]["a"])
    assert_equal({ ok: false, class: "error" }, view[:checks]["b"])
  end

  # The open view is an allow-list: an upstream's words, and anything the
  # check's exception carries, never reach it or the log.
  def test_no_exception_text_reaches_the_view_or_the_log
    @suite.register(:lightdash) { raise "401 for key #{SECRET} at https://user:#{SECRET}@example.invalid" }
    @suite.register(:slack) { raise Trellis::DeepHealth::TokenRejected, "invalid_auth #{SECRET}" }

    out, err = capture_io { @json = JSON.generate(@suite.open_view) }
    refute_match SECRET, @json
    refute_match SECRET, out + err
    assert_match(/lightdash failed \(error\)/, err)
  end

  def test_a_returned_http_response_is_judged_by_its_status
    @suite.register(:unauthorized) { Net::HTTPUnauthorized.new("1.1", "401", "Unauthorized") }
    @suite.register(:down) { Net::HTTPServiceUnavailable.new("1.1", "503", "Unavailable") }
    @suite.register(:fine) { Net::HTTPOK.new("1.1", "200", "OK") }

    checks = view[:checks]
    assert_equal "token_rejected", checks["unauthorized"][:class]
    assert_equal "unavailable", checks["down"][:class]
    assert_equal({ ok: true }, checks["fine"])
  end

  # A hung vendor costs one deadline, not one per caller, and the call is stopped.
  def test_a_check_past_the_deadline_times_out_and_is_stopped
    @suite.deadline = 0.2
    finished = false
    @suite.register(:hung) do
      sleep 5
      finished = true
    end
    @suite.register(:quick) { true }

    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    v = view
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

    assert_operator elapsed, :<, 1.5
    assert_equal({ ok: false, class: "timeout" }, v[:checks]["hung"])
    assert_equal({ ok: true }, v[:checks]["quick"])
    assert_equal "hung", v[:cause]
    sleep 0.05
    refute finished, "the hung check was killed at the deadline"
  end

  def test_a_passing_result_is_reused_for_the_ttl
    calls = 0
    @suite.register(:counted) { calls += 1 }

    view
    @now += 59
    view
    assert_equal 1, calls

    @now += 2
    view
    assert_equal 2, calls
  end

  # Anonymous traffic during an outage must not call the vendor on every request.
  def test_a_failing_result_is_held_for_the_failure_ttl
    calls = 0
    @suite.register(:counted) do
      calls += 1
      raise Trellis::DeepHealth::TokenRejected
    end

    view
    @now += 119
    view
    assert_equal 1, calls

    @now += 2
    view
    assert_equal 2, calls
  end

  def test_reset_forgets_the_cache
    calls = 0
    @suite.register(:counted) { calls += 1 }
    view
    @suite.reset!
    view
    assert_equal 2, calls
  end

  # Concurrent callers share one run instead of each starting their own.
  def test_concurrent_callers_share_one_run
    calls = Queue.new
    @suite.register(:slow) do
      calls << 1
      sleep 0.1
      true
    end

    capture_io { 5.times.map { Thread.new { @suite.open_view } }.each(&:join) }
    assert_equal 1, calls.size
  end

  # Once there is a report, a caller that arrives mid-run gets it at once
  # instead of parking a request thread for the deadline.
  def test_callers_during_a_refresh_get_the_last_report_without_waiting
    gate = Queue.new
    first = true
    @suite.register(:gated) do
      if first
        first = false
      else
        gate.pop
      end
      true
    end
    view
    @now += 61

    refresher = Thread.new { capture_io { @suite.open_view } }
    sleep 0.05 until refresher.status == "sleep"
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    assert_equal true, view[:ok]
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 0.5
    gate << :go
    refresher.join
  end

  # A check thread killed from outside has no value; that must read as a failure.
  def test_a_check_killed_from_outside_fails_closed
    @suite.register(:killed) { Thread.current.kill }

    assert_equal({ ok: false, class: "error" }, view[:checks]["killed"])
  end

  def test_a_run_that_cannot_start_is_cached_as_a_failure
    @suite.register(:a) { true }
    def @suite.run = raise(ThreadError, "can't create Thread")

    v = view
    assert_equal false, v[:ok]
    assert_equal "deep_health", v[:cause]
  end

  def test_registration_rules
    @suite.register(:lightdash) { true }
    assert_raises(ArgumentError) { @suite.register(:lightdash) { true } }
    assert_raises(ArgumentError) { @suite.register("Bad Name") { true } }
    assert_raises(ArgumentError) { @suite.register(:no_block) }
  end

  def test_no_checks_is_ok
    assert_equal({ ok: true, checked_at: view[:checked_at], cause: nil, checks: {} }, view)
  end
end

class TrellisDeepHealthEndpointTest < Minitest::Test
  def setup
    @suite = Trellis::DeepHealth::Suite.new
    @app = Trellis::DeepHealth::Endpoint.new(@suite)
  end

  def call(method = "GET")
    status = headers = body = nil
    capture_io { status, headers, body = @app.call("REQUEST_METHOD" => method, "PATH_INFO" => "") }
    [status, headers, body.join]
  end

  def test_200_when_every_check_passes
    @suite.register(:ok) { true }
    status, headers, body = call

    assert_equal 200, status
    assert_equal "application/json", headers["content-type"]
    assert_equal "no-store", headers["cache-control"]
    assert_equal true, JSON.parse(body)["ok"]
  end

  def test_503_when_one_fails
    @suite.register(:slack) { raise Trellis::DeepHealth::TokenRejected }
    status, _headers, body = call

    assert_equal 503, status
    parsed = JSON.parse(body)
    assert_equal "slack", parsed["cause"]
    assert_equal({ "ok" => false, "class" => "token_rejected" }, parsed["checks"]["slack"])
    assert_equal %w[cause checked_at checks ok], parsed.keys.sort
  end

  def test_head_has_no_body_and_post_is_refused
    @suite.register(:ok) { true }
    assert_equal [200, ""], call("HEAD").values_at(0, 2)
    assert_equal 405, call("POST").first
  end

  def test_the_endpoint_never_raises
    def @suite.open_view = raise("kaboom #{TrellisDeepHealthTest::SECRET}")
    status, _headers, body = call

    assert_equal 503, status
    refute_match TrellisDeepHealthTest::SECRET, body
  end
end

# DeepHealth.get against a throwaway local server: the status mapping a check
# relies on, and the timeout.
class TrellisDeepHealthGetTest < Minitest::Test
  def serve(status, delay: 0)
    server = TCPServer.new("127.0.0.1", 0)
    @thread = Thread.new do
      client = server.accept
      while (line = client.gets) && line != "\r\n"; end
      sleep delay
      client.write "HTTP/1.1 #{status} X\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
      client.close
    rescue IOError, SystemCallError
      nil
    ensure
      server.close
    end
    "http://127.0.0.1:#{server.addr[1]}/api/v1/org"
  end

  def teardown
    @thread&.kill
  end

  def test_status_mapping
    assert_equal "200", Trellis::DeepHealth.get(serve(200)).code
    assert_raises(Trellis::DeepHealth::TokenRejected) { Trellis::DeepHealth.get(serve(401)) }
    assert_raises(Trellis::DeepHealth::TokenRejected) { Trellis::DeepHealth.get(serve(403)) }
    assert_raises(Trellis::DeepHealth::Unavailable) { Trellis::DeepHealth.get(serve(502)) }
    assert_raises(Trellis::DeepHealth::Unavailable) { Trellis::DeepHealth.get(serve(429)) }
    error = assert_raises(Trellis::DeepHealth::Failure) { Trellis::DeepHealth.get(serve(404)) }
    assert_equal "error", Trellis::DeepHealth.classify(error)
  end

  def test_slow_answer_is_a_timeout
    url = serve(200, delay: 2)
    error = assert_raises(Net::ReadTimeout) { Trellis::DeepHealth.get(url, timeout: 0.2) }
    assert_equal "timeout", Trellis::DeepHealth.classify(error)
  end

  def test_refused_connection_is_unavailable
    port = TCPServer.open("127.0.0.1", 0) { |s| s.addr[1] }
    error = assert_raises(Errno::ECONNREFUSED) { Trellis::DeepHealth.get("http://127.0.0.1:#{port}/") }
    assert_equal "unavailable", Trellis::DeepHealth.classify(error)
  end
end
