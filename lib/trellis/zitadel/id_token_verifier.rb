# frozen_string_literal: true

require "openssl"

module Trellis
  module Zitadel
    # Checks the ID token an app receives at the end of its own sign-in (the
    # authorization-code flow): the proof that this person just signed in to
    # this app. Not for bearer tokens on an API; those are access tokens, and
    # TokenVerifier refuses ID tokens for that reason.
    #
    #   SIGN_IN = Trellis::Zitadel::IdTokenVerifier.new(issuer: ..., client_id: ENV["OIDC_CLIENT_ID"])
    #   claims  = SIGN_IN.verify!(tokens["id_token"], nonce: session_nonce)
    #
    # The same signature, issuer, expiry and key handling as TokenVerifier,
    # then: aud includes the app's client id (and, when aud names more than one
    # party, azp is the client id), sub and iat hold, and the nonce matches the
    # one this sign-in started with, compared in constant time.
    class IdTokenVerifier < TokenVerifier
      def initialize(issuer:, client_id:, **options)
        @expected_client = client_id.to_s
        super(issuer: issuer, audience: client_id, **options)
      end

      def verify!(token, nonce:)
        token = token.to_s
        raise Invalid, "not a JWT" unless token.match?(JWT_SHAPE)

        claims = decode(token)
        problem = common_problem(claims) || id_problem(claims, nonce)
        raise Invalid, problem if problem

        claims
      end

      def verify(token, nonce:)
        verify!(token, nonce: nonce)
      rescue Invalid
        nil
      end

      private

      def id_problem(claims, nonce)
        audiences = Array(claims["aud"])
        return "wrong client" if audiences.size > 1 && claims["azp"].to_s != @expected_client

        expected = nonce.to_s
        actual = claims["nonce"].to_s
        return "nonce mismatch" if expected.empty? || actual.bytesize != expected.bytesize ||
                                   !OpenSSL.fixed_length_secure_compare(actual, expected)

        nil
      end
    end
  end
end
