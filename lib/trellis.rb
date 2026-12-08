# frozen_string_literal: true

require_relative "trellis/version"
require_relative "trellis/observability"
require_relative "trellis/checkin"
require_relative "trellis/deep_health"
require_relative "trellis/clock"
require_relative "trellis/zitadel"

# The fleet's shared decisions, in one place that can be changed once.
#
# Not a framework and not a place for code that merely repeats — a decision
# earns a spot here when we want every app to make it the same way, forever.
# Everything is inert without configuration, so an app can adopt Trellis before
# it adopts any of what Trellis offers.
module Trellis
  class << self
    # Report errors the way the fleet reports errors. Rails apps get this for
    # free through the railtie; call it directly from a plain Ruby entrypoint.
    def install_observability!(**options, &block)
      Observability.install!(**options, &block)
    end

    # Tell the monitor this job finished. Call it at the end of the work.
    def checkin(name)
      Checkin.call(name)
    end

    # Run a block on a schedule, report its errors and check in when it
    # finishes. See Trellis::Clock.
    def schedule(name, **options, &block)
      Clock.schedule(name, **options, &block)
    end
  end
end

require_relative "trellis/railtie" if defined?(::Rails::Railtie)
