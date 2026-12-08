# frozen_string_literal: true

module Trellis
  # Checking that a Zitadel token is genuine, done the same way everywhere
  # (identity#53). Before this, nine apps each carried their own copy, all
  # different; a fix to key caching or clock skew had to be made nine times,
  # and some never got it.
  #
  #   VERIFIER = Trellis::Zitadel::TokenVerifier.new(
  #     issuer: "https://identity.jumpstartlab.com", audience: ENV["ZITADEL_PROJECT_ID"])
  #   claims = VERIFIER.verify!(bearer)          # or VERIFIER.verify(bearer) -> claims | nil
  #   Trellis::Zitadel::Claims.verified_email(claims)
  #
  # Authentication only: whether a token is genuine, unexpired and meant for
  # this app. Who may do what (grants, roles, which actors to trust) stays in
  # each app.
  module Zitadel
    autoload :KeySet, "trellis/zitadel/key_set"
    autoload :TokenVerifier, "trellis/zitadel/token_verifier"
    autoload :IdTokenVerifier, "trellis/zitadel/id_token_verifier"
    autoload :Claims, "trellis/zitadel/claims"

    # A token that is not genuine, or not for us. Answer 401.
    class Error < StandardError; end
    class Invalid < Error; end
    # There is no key set to check against: Zitadel unreachable and nothing
    # cached. Still an Error (a caller rescuing only Error fails closed), but
    # worth a 503 with Retry-After rather than a 401.
    class Unavailable < Error; end

    def self.default_logger
      return ::Rails.logger if defined?(::Rails) && ::Rails.respond_to?(:logger) && ::Rails.logger

      require "logger"
      @default_logger ||= Logger.new($stderr, level: Logger::WARN)
    end
  end
end
