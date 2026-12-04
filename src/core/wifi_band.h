#pragma once

#include <Arduino.h>
#include "core/wifi_channels.h"

namespace wifi_band {

/**
 * Resolve and optionally apply the hardware band mode.
 *
 * The exact validation/error behavior is shared by every radio command.
 */
bool configure(const char* band, WifiBandMode& mode, String& error,
               bool applyHardwareMode = true);

}  // namespace wifi_band
