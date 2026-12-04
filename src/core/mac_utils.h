#pragma once

#include <cstdint>
#include <cstdio>

namespace mac_utils {

/** Parse the canonical XX:XX:XX:XX:XX:XX representation. */
inline bool parse(const char* text, uint8_t out[6]) {
    if (text == nullptr || text[0] == '\0') return false;
    return std::sscanf(text, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
                       &out[0], &out[1], &out[2], &out[3], &out[4],
                       &out[5]) == 6;
}

inline void format(const uint8_t mac[6], char out[18]) {
    std::snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

}  // namespace mac_utils
