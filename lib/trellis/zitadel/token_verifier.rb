# frozen_string_literal: true

require "jwt"

module Trellis
  module Zitadel
    # Is this a genuine Zitadel access token, meant for this app? RS256 against
    # the issuer's keys (KeySet), then:
    #
    # - iss is the issuer; aud includes one of +audience+ (a project id, or a
    #   list); exp and nbf hold, with LEEWAY seconds of clock skew;
    # - exp, iat and sub are present, and iat is not in the future;
    # - it is not an ID token (it carries nonce or at_hash): ID tokens prove a
    #   sign-in to the app that asked for one, not access to anyone else;
    # - azp is +client_id+, when one is pinned (party-line's enrollment door).
    #
    # A key Zitadel minted moments ago may not be published yet: it signs with
    # a key the moment it creates it, and the key reaches /oauth/v2/keys a beat
    # later. A token under a kid minted in the last FRESH_KID_WINDOW therefore
    # waits up to PUBLISH_WAIT for it, refetching every PUBLISH_POLL (from
    # Valet, valet#151). Any other unknown kid is refused at once.
    class TokenVerifier
      LEEWAY = 30
      ID_TOKEN_CLAIMS = %w[nonce at_hash].freeze
      REQUIRED_CLAIMS = %w[exp iat sub].freeze
      JWT_SHAPE = /\A[\w-]+\.[\w-]+\.[\w-]+\z/
      FRESH_KID_WINDOW = 60
      PUBLISH_WAIT = 5
      PUBLISH_POLL = 0.5
      # Zitadel ids are sonyflakes: the bits above the low 24 count 10 ms ticks
      # since this epoch, so a kid says when its key was minted.
      ZITADEL_ID_EPOCH = Time.utc(2019, 4, 29).to_f

      attr_reader :issuer, :audiences

      def initialize(issuer:, audience:, client_id: nil, jwks_uri: nil, keys: nil, logger: Zitadel.default_logger,
                     publish_wait: PUBLISH_WAIT)
        @issuer = issuer.to_s.chomp("/")
        @audiences = Array(audience).map(&:to_s).reject(&:empty?)
        raise ArgumentError, "a TokenVerifier needs at least one audience" if @audiences.empty?

        @client_id = client_id&.to_s
        # Injected keys are kept; otherwise the process-wide set is looked up on
        # each use, so KeySet.reset! (tests, forks) reaches verifiers built
        # earlier too, instead of leaving them on an orphaned cache.
        @injected_keys = keys
        @jwks_uri = jwks_uri || "#{@issuer}/oauth/v2/keys"
        @logger = logger
        @publish_wait = publish_wait
      end

      # The token's claims. Raises Invalid (answer 401) or Unavailable (503).
      def verify!(token)
        token = token.to_s
        raise Invalid, "not a JWT" unless token.match?(JWT_SHAPE)

        claims = decode(token)
        problem = claim_problem(claims)
        raise Invalid, problem if problem

        claims
      end

      # The claims, or nil for any token that doesn't verify. Unavailable still
      # raises: "Zitadel is down" is not "this token is forged".
      def verify(token)
        verify!(token)
      rescue Invalid
        nil
      end

      private

      def decode(token)
        waiting = false
        deadline = nil
        # The gem calls this with the token's kid, and again with kid_not_found
        # when the set lacks it; that second call may refetch, more often while
        # a fresh kid is being waited for.
        loader = lambda do |options|
          refresh = options[:kid_not_found] || options[:invalidate]
          key_set.keys(refresh: refresh ? (waiting ? :poll : true) : false)
        end
        loop do
          claims, _header = JWT.decode(token, nil, true,
            algorithms: [ "RS256" ], jwks: loader,
            iss: @issuer, verify_iss: true, aud: @audiences, verify_aud: true,
            verify_expiration: true, verify_not_before: true, leeway: LEEWAY,
            required_claims: REQUIRED_CLAIMS)
          @logger.info("zitadel.jwks kid appeared after a wait") if waiting
          return claims
        rescue JWT::DecodeError => e
          raise unless fresh_unpublished_kid?(token, e)

          deadline ||= monotonic + @publish_wait
          raise if monotonic >= deadline

          waiting = true
          sleep PUBLISH_POLL
        end
      rescue Unavailable
        raise
      rescue JWT::DecodeError, JWT::JWKError, Error => e
        raise Invalid, e.message
      end

      def key_set = @injected_keys || KeySet.for(@jwks_uri, logger: @logger)

      def claim_problem(claims)
        common_problem(claims) || access_problem(claims)
      end

      # What any Zitadel token must satisfy, access or ID.
      def common_problem(claims)
        iat = claims["iat"]
        return "invalid iat" unless iat.is_a?(Numeric) && iat <= Time.now.to_i + LEEWAY
        return "invalid sub" unless claims["sub"].is_a?(String) && !claims["sub"].empty?

        nil
      end

      def access_problem(claims)
        return "an ID token is not an access token" if ID_TOKEN_CLAIMS.any? { |name| claims.key?(name) }
        return "wrong client" if @client_id && claims["azp"].to_s != @client_id

        nil
      end

      def fresh_unpublished_kid?(token, error)
        return false unless error.message.start_with?("Could not find public key for kid")

        kid = JWT::EncodedToken.new(token).header["kid"].to_s
        return false unless kid.match?(/\A\d{15,20}\z/)

        age = Time.now.to_f - (ZITADEL_ID_EPOCH + (kid.to_i >> 24) / 100.0)
        age.between?(-5, FRESH_KID_WINDOW)
      rescue JWT::DecodeError
        false
      end

      def monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
