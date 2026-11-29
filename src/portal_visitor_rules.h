// portal_visitor_rules.h
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

namespace portal_visitor {

constexpr size_t kMaxVisitors = 24;
constexpr uint16_t kDefaultIdleKickSeconds = 120;
constexpr uint16_t kMinIdleKickSeconds = 30;
constexpr uint16_t kMaxIdleKickSeconds = 600;

inline uint16_t normalizeIdleKickSeconds(int requestedSeconds) {
    if (requestedSeconds <= 0) return 0;
    if (requestedSeconds < kMinIdleKickSeconds) return kMinIdleKickSeconds;
    if (requestedSeconds > kMaxIdleKickSeconds) return kMaxIdleKickSeconds;
    return static_cast<uint16_t>(requestedSeconds);
}

inline bool idleTimeoutElapsed(uint32_t nowMs, uint32_t lastActivityMs,
                               uint16_t idleKickSeconds) {
    if (idleKickSeconds == 0) return false;
    const uint32_t idleMs = nowMs - lastActivityMs;
    return idleMs >= static_cast<uint32_t>(idleKickSeconds) * 1000U;
}

inline bool parseMac(const char* text, uint8_t out[6]) {
    if (!text || !out) return false;
    if (text[0] == '\0' || text[17] != '\0') return false;
    for (size_t i = 0; i < 6; ++i) {
        const size_t base = i * 3;
        if (i < 5 && text[base + 2] != ':') return false;
        int high = 0;
        int low = 0;
        for (int nibble = 0; nibble < 2; ++nibble) {
            const char c = text[base + nibble];
            int value = -1;
            if (c >= '0' && c <= '9') value = c - '0';
            else if (c >= 'a' && c <= 'f') value = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') value = c - 'A' + 10;
            if (value < 0) return false;
            if (nibble == 0) high = value;
            else low = value;
        }
        out[i] = static_cast<uint8_t>((high << 4) | low);
    }
    return true;
}

inline void formatMac(const uint8_t mac[6], char out[18]) {
    if (!mac || !out) return;
    snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

inline bool isUnicastMac(const uint8_t mac[6]) {
    return mac && (mac[0] & 0x01U) == 0;
}

inline bool macEquals(const uint8_t a[6], const uint8_t b[6]) {
    if (!a || !b) return false;
    for (size_t i = 0; i < 6; ++i) {
        if (a[i] != b[i]) return false;
    }
    return true;
}

}  // namespace portal_visitor
