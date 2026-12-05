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

/**
 * Ensure the C5 radio is in AUTO band mode before selecting a channel.
 *
 * The Arduino/IDF recommendation is to switch bands through
 * esp_wifi_set_channel() while band mode remains AUTO. Forcing 2G_ONLY or
 * 5G_ONLY at runtime can strand an already-started APSTA interface on the
 * wrong band and make 5 GHz raw TX/capture fail.
 */
bool prepareForChannel(uint8_t channel, String& error);

}  // namespace wifi_band
