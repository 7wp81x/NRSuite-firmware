#pragma once

#include <cstring>

namespace app_policy {

/**
 * Commands that previously emitted timing/heap telemetry. Keep the diagnostic
 * coverage unchanged while moving command classification out of main.cpp.
 */
inline bool shouldLogMemoryCommand(const char* cmd) {
    if (cmd == nullptr || cmd[0] == '\0') return false;
    return std::strcmp(cmd, "SCAN_WIFI") == 0 ||
           std::strcmp(cmd, "DEAUTH") == 0 ||
           std::strcmp(cmd, "DEAUTH_BURST") == 0 ||
           std::strcmp(cmd, "WPS_PIXIE_ATTEMPT") == 0 ||
           std::strstr(cmd, "START") != nullptr ||
           std::strstr(cmd, "STOP") != nullptr;
}

}  // namespace app_policy
