# frozen_string_literal: true

require "minitest/autorun"
require "openssl"
require "logger"
require "jwt"
require "trellis"

# Real RS256 tokens against an in-memory key endpoint. Nothing talks to a
# network.
class TrellisZitadelTest < Minitest::Test
  ISSUER = "https://identity.example.com"
  AUDIENCE = "111111111111111111"
  Z = Trellis::Zitadel

  # A JWKS endpoint that serves whichever keys it is told to and counts calls.
  class Endpoint
    attr_accessor :keys, :fail
    attr_reader :calls

    def initialize(keys) = (@keys = keys) && (@calls = 0)

    def call
      @calls += 1
      raise Z::Error, "JWKS unreachable: test" if @fail

      { "keys" => @keys.map { |key| key[:jwk] } }
    end
  end

  def self.key(kid)
    rsa = OpenSSL::PKey::RSA.generate(2048)
    { kid: kid, rsa: rsa, jwk: JWT::JWK.new(rsa.public_key, kid: kid).export.transform_keys(&:to_s) }
  end

  OLD = key("100000000000000001")
  NEW = key("100000000000000002")

  def setup
    @now = 1000.0
    @endpoint = Endpoint.new([ OLD ])
    @keys = Z::KeySet.new("test://jwks", fetcher: @endpoint, clock: -> { @now }, logger: Logger.new(nil))
    @verifier = Z::TokenVerifier.new(issuer: ISSUER, audience: AUDIENCE, keys: @keys, logger: Logger.new(nil), publish_wait: 0.6)
  end

  def token(key = OLD, kid: key[:kid], **claims)
    now = Time.now.to_i
    payload = { "iss" => ISSUER, "aud" => [ AUDIENCE ], "sub" => "42", "iat" => now, "exp" => now + 600 }
              .merge(claims.transform_keys(&:to_s)).compact
    JWT.encode(payload, key[:rsa], "RS256", { kid: kid })
  end

  def refused(tok, pattern = nil)
    error = assert_raises(Z::Invalid) { @verifier.verify!(tok) }
    assert_match(pattern, error.message) if pattern
    assert_nil @verifier.verify(tok)
  end

  # --- the token ------------------------------------------------------------

  def test_a_genuine_access_token_verifies
    claims = @verifier.verify!(token)
    assert_equal "42", claims["sub"]
  end

  def test_any_of_several_audiences_is_accepted
    verifier = Z::TokenVerifier.new(issuer: ISSUER, audience: [ "999", AUDIENCE ], keys: @keys, logger: Logger.new(nil))
    assert verifier.verify!(token)
  end

  def test_wrong_issuer_audience_or_expiry_is_refused
    refused(token(iss: "https://evil.example.com"))
    refused(token(aud: [ "999" ]))
    refused(token(exp: Time.now.to_i - 60))
  end

  def test_thirty_seconds_of_clock_skew_is_allowed_and_no_more
    assert @verifier.verify!(token(exp: Time.now.to_i - 20))
    refused(token(nbf: Time.now.to_i + 60))
    refused(token(iat: Time.now.to_i + 60), /iat/)
  end

  def test_sub_exp_and_iat_are_required
    refused(token(sub: nil))
    refused(token(iat: nil))
    refused(token(exp: nil))
  end

  def test_an_id_token_is_not_an_access_token
    refused(token(nonce: "n"), /ID token/)
    refused(token(at_hash: "h"), /ID token/)
  end

  def test_a_pinned_client_refuses_tokens_minted_for_another
    pinned = Z::TokenVerifier.new(issuer: ISSUER, audience: AUDIENCE, client_id: "cli", keys: @keys, logger: Logger.new(nil))
    assert pinned.verify!(token(azp: "cli"))
    assert_raises(Z::Invalid) { pinned.verify!(token(azp: "other")) }
  end

  def test_garbage_and_wrong_algorithms_are_refused
    refused("not-a-token")
    refused(JWT.encode({ "sub" => "42" }, "s" * 32, "HS256"))
  end

  def test_an_audience_is_required_to_build_a_verifier
    assert_raises(ArgumentError) { Z::TokenVerifier.new(issuer: ISSUER, audience: nil, keys: @keys) }
  end

  # --- the keys -------------------------------------------------------------

  def test_keys_are_fetched_once_and_reused
    3.times { @verifier.verify!(token) }
    assert_equal 1, @endpoint.calls
  end

  def test_a_rotated_key_is_picked_up_by_refetching
    @verifier.verify!(token)
    @now += 10
    @endpoint.keys = [ OLD, NEW ]
    assert @verifier.verify!(token(NEW))
    assert_equal 2, @endpoint.calls
  end

  def test_forged_kids_cannot_turn_every_request_into_a_fetch
    @verifier.verify!(token)
    @now += 10
    forged = self.class.key("100000000000000099") # an old sonyflake: no wait
    5.times { refused(token(forged)) }
    assert_equal 2, @endpoint.calls, "one refetch for the unknown kid, then the throttle holds"
  end

  def test_with_no_keys_and_zitadel_down_it_is_unavailable_not_invalid
    @endpoint.fail = true
    assert_raises(Z::Unavailable) { @verifier.verify!(token) }
    assert_raises(Z::Unavailable) { @verifier.verify(token) }
  end

  def test_a_failed_refresh_keeps_serving_the_keys_it_had
    @verifier.verify!(token)
    @now += Z::KeySet::TTL + Z::KeySet::MIN_REFRESH_INTERVAL + 1
    @endpoint.fail = true
    assert @verifier.verify!(token)
    assert_equal 2, @endpoint.calls
  end

  def test_a_key_minted_moments_ago_is_waited_for
    fresh = self.class.key(fresh_kid)
    @verifier.verify!(token)
    @endpoint.keys = [ OLD ]
    endpoint = @endpoint
    endpoint.define_singleton_method(:call) do
      @calls += 1
      # Zitadel publishes the new key a beat after signing with it.
      self.keys = [ OLD, fresh ] if @calls >= 3
      { "keys" => keys.map { |key| key[:jwk] } }
    end
    keys = Z::KeySet.new("test://jwks2", fetcher: endpoint, logger: Logger.new(nil))
    verifier = Z::TokenVerifier.new(issuer: ISSUER, audience: AUDIENCE, keys: keys, logger: Logger.new(nil), publish_wait: 3)
    assert verifier.verify!(token(fresh))
  end

  def test_a_fresh_kid_that_never_appears_is_refused_after_the_wait
    fresh = self.class.key(fresh_kid)
    keys = Z::KeySet.new("test://jwks3", fetcher: @endpoint, logger: Logger.new(nil))
    verifier = Z::TokenVerifier.new(issuer: ISSUER, audience: AUDIENCE, keys: keys, logger: Logger.new(nil), publish_wait: 0.6)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    assert_raises(Z::Invalid) { verifier.verify!(token(fresh)) }
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 3
  end

  def test_the_process_wide_set_is_shared_per_uri
    assert_same Z::KeySet.for("https://a.example/keys"), Z::KeySet.for("https://a.example/keys")
    refute_same Z::KeySet.for("https://a.example/keys"), Z::KeySet.for("https://b.example/keys")
  ensure
    Z::KeySet.reset!
  end

  def test_a_verifier_built_before_a_reset_uses_the_fresh_shared_set
    verifier = Z::TokenVerifier.new(issuer: ISSUER, audience: AUDIENCE, logger: Logger.new(nil))
    Z::KeySet.reset!
    Z::KeySet.for("#{ISSUER}/oauth/v2/keys").put({ "keys" => [ OLD[:jwk] ] })
    assert verifier.verify!(token)
  ensure
    Z::KeySet.reset!
  end

  # --- ID tokens at sign-in ------------------------------------------------

  def id_verifier = Z::IdTokenVerifier.new(issuer: ISSUER, client_id: "web-client", keys: @keys, logger: Logger.new(nil))

  def test_an_id_token_for_this_client_with_the_right_nonce_verifies
    claims = id_verifier.verify!(token(aud: [ "web-client" ], nonce: "n-123"), nonce: "n-123")
    assert_equal "42", claims["sub"]
  end

  def test_an_id_token_with_the_wrong_or_no_nonce_is_refused
    assert_raises(Z::Invalid) { id_verifier.verify!(token(aud: [ "web-client" ], nonce: "n-123"), nonce: "other") }
    assert_raises(Z::Invalid) { id_verifier.verify!(token(aud: [ "web-client" ]), nonce: "n-123") }
    assert_raises(Z::Invalid) { id_verifier.verify!(token(aud: [ "web-client" ], nonce: ""), nonce: "") }
    assert_nil id_verifier.verify(token(aud: [ "web-client" ], nonce: "a"), nonce: "b")
  end

  def test_an_id_token_for_another_client_is_refused
    assert_raises(Z::Invalid) { id_verifier.verify!(token(aud: [ "other-client" ], nonce: "n"), nonce: "n") }
    assert_raises(Z::Invalid) { id_verifier.verify!(token(aud: [ "web-client", "x" ], azp: "x", nonce: "n"), nonce: "n") }
    assert id_verifier.verify!(token(aud: [ "web-client", "x" ], azp: "web-client", nonce: "n"), nonce: "n")
  end

  def test_an_id_token_still_needs_a_good_signature_expiry_and_sub
    forged = self.class.key(OLD[:kid])
    assert_raises(Z::Invalid) { id_verifier.verify!(token(forged, aud: [ "web-client" ], nonce: "n"), nonce: "n") }
    assert_raises(Z::Invalid) { id_verifier.verify!(token(aud: [ "web-client" ], nonce: "n", exp: Time.now.to_i - 120), nonce: "n") }
    assert_raises(Z::Invalid) { id_verifier.verify!(token(aud: [ "web-client" ], nonce: "n", sub: nil), nonce: "n") }
  end

  # --- claims ---------------------------------------------------------------

  def test_only_a_verified_address_is_an_address
    assert_equal "pat@example.com", Z::Claims.verified_email({ "email" => " Pat@Example.com", "email_verified" => true })
    assert_nil Z::Claims.verified_email({ "email" => "pat@example.com" })
    assert_nil Z::Claims.verified_email({ "email" => "pat@example.com", "email_verified" => "true" })
  end

  def test_actor_and_client
    assert_nil Z::Claims.actor({ "sub" => "1" })
    assert_equal "9", Z::Claims.actor({ "act" => { "sub" => "9" } })
    assert_equal "", Z::Claims.actor({ "act" => "bogus" })
    assert_equal "acme", Z::Claims.client({ "urn:jumpstartlab:client" => "acme" })
    assert_nil Z::Claims.client({})
  end

  private

  # A sonyflake-shaped id minted now.
  def fresh_kid
    ticks = ((Time.now.to_f - Z::TokenVerifier::ZITADEL_ID_EPOCH) * 100).to_i
    ((ticks << 24) | 12_345).to_s
  end
end
