#pragma once

#include <cstdint>

enum class WifiBandMode : uint8_t {
    BAND_2G = 0,
    BAND_5G,
    AUTO,
};

namespace wifi_channels {

inline constexpr uint8_t k5GChannels[] = {
    36, 40, 44, 48, 52, 56, 60, 64,
    100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
    149, 153, 157, 161, 165, 169, 173, 177,
};

inline constexpr bool is5GhzEnabled() {
#if defined(CONFIG_IDF_TARGET_ESP32C5)
    return true;
#else
    return false;
#endif
}

inline bool isValidChannel(uint8_t channel) {
    if (channel >= 1 && channel <= 14) return true;
    for (uint8_t ch : k5GChannels) {
        if (ch == channel) return true;
    }
    return false;
}

inline const char* bandForChannel(uint8_t channel) {
    return channel >= 36 ? "5g" : "2g";
}

inline const char* bandModeName(WifiBandMode mode) {
    switch (mode) {
        case WifiBandMode::BAND_2G: return "2g";
        case WifiBandMode::BAND_5G: return "5g";
        case WifiBandMode::AUTO: return "auto";
    }
    return "2g";
}

inline int channel5gBit(uint8_t channel) {
    switch (channel) {
        case 36: return 1;
        case 40: return 2;
        case 44: return 3;
        case 48: return 4;
        case 52: return 5;
        case 56: return 6;
        case 60: return 7;
        case 64: return 8;
        case 100: return 9;
        case 104: return 10;
        case 108: return 11;
        case 112: return 12;
        case 116: return 13;
        case 120: return 14;
        case 124: return 15;
        case 128: return 16;
        case 132: return 17;
        case 136: return 18;
        case 140: return 19;
        case 144: return 20;
        case 149: return 21;
        case 153: return 22;
        case 157: return 23;
        case 161: return 24;
        case 165: return 25;
        case 169: return 26;
        case 173: return 27;
        case 177: return 28;
        default: return -1;
    }
}

}  // namespace wifi_channels
