# frozen_string_literal: true

module Trellis
  module Zitadel
    # Reading a verified token's claims the way the fleet agreed to.
    module Claims
      CLIENT = "urn:jumpstartlab:client"

      module_function

      # The address, only when Zitadel says it is verified. A user can set
      # their email to anything until they confirm it, so every rule keyed on
      # an address must use this. The identity repo's enrichAccessTokenEmail
      # action always sends email_verified with email; missing means no.
      def verified_email(claims)
        return nil unless claims.is_a?(Hash) && claims["email_verified"] == true

        email = claims["email"].to_s.strip.downcase
        email.empty? ? nil : email
      end

      # The immediate actor of an exchanged (RFC 8693) token: the top-level
      # act.sub. nil when there is no act claim (a direct sign-in). A malformed
      # act yields "", which no allowlist matches, so it is refused rather than
      # mistaken for a direct sign-in.
      def actor(claims)
        return nil unless claims.is_a?(Hash) && claims.key?("act")

        act = claims["act"]
        act.is_a?(Hash) ? act["sub"].to_s : ""
      end

      # The tenant the caller belongs to (identity's stampClient action).
      def client(claims)
        value = claims.is_a?(Hash) ? claims[CLIENT].to_s : ""
        value.empty? ? nil : value
      end
    end
  end
end
