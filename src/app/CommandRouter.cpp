#include "app/CommandRouter.h"

#include <cstring>
#include "commands/system_commands.h"
#include "commands/wifi_commands.h"
#include "commands/deauth_commands.h"

namespace {
constexpr CommandRoute kCommandRoutes[] = {
    {"PING", handlePingCommand},
    {"REBOOT", handleRebootCommand},
    {"SET_COUNTRY", handleSetCountryCommand},
    {"STOP_ALL", handleStopAllCommand},
    {"SCAN_WIFI", handleWifiScanCommand},
    {"SCAN_RESULTS", handleScanResultsCommand},
    {"SET_CHANNEL", handleSetChannelCommand},
    {"DEAUTH", handleDeauthCommand},
    {"DEAUTH_CAPTURE", handleDeauthCommand},
    {"DEAUTH_BURST", handleDeauthBurstCommand},
    {"DEAUTH_MULTI", handleDeauthMultiCommand},
    {"DEAUTH_STOP", handleDeauthStopCommand},
    {"DEAUTH_CHANNEL_CAPTURE", handleDeauthChannelCaptureCommand},
    {"DEAUTH_DETECT_START", handleDeauthDetectStartCommand},
    {"DEAUTH_DETECT_STOP", handleDeauthDetectStopCommand},
    {"DEAUTH_DETECT_STATUS", handleDeauthDetectStatusCommand},
};
}  // namespace

bool dispatchRoutedCommand(uint8_t id, JsonDocument& doc,
                           CommandContext& context) {
    const char* command = doc["cmd"] | "";
    if (command[0] == '\0') return false;
    for (const CommandRoute& route : kCommandRoutes) {
        if (std::strcmp(command, route.name) == 0) {
            return route.handler(id, doc, context);
        }
    }
    return false;
}
