#pragma once

#include <cstring>
#include "core/wifi_channels.h"

namespace wifi_band {

struct Selection {
    bool ok = false;
    WifiBandMode mode = WifiBandMode::BAND_2G;
    const char* error = nullptr;
};

/**
 * Resolve a protocol band name to the runtime band mode.
 *
 * This is deliberately hardware-free so the accepted names, fallback for
 * auto mode, and exact error strings can be covered by native tests.
 */
inline Selection selectBand(const char* band, bool fiveGhzEnabled) {
    Selection selection;
    if (band == nullptr) {
        selection.error = "unsupported band";
        return selection;
    }
    if (std::strcmp(band, "auto") == 0) {
        selection.ok = true;
        selection.mode = fiveGhzEnabled ? WifiBandMode::AUTO : WifiBandMode::BAND_2G;
    } else if (std::strcmp(band, "2g") == 0 ||
               std::strcmp(band, "2.4g") == 0) {
        selection.ok = true;
        selection.mode = WifiBandMode::BAND_2G;
    } else if (std::strcmp(band, "5g") == 0) {
        if (!fiveGhzEnabled) {
            selection.error = "5 GHz is not enabled in this firmware build";
        } else {
            selection.ok = true;
            selection.mode = WifiBandMode::BAND_5G;
        }
    } else {
        selection.error = "unsupported band";
    }
    return selection;
}

}  // namespace wifi_band
