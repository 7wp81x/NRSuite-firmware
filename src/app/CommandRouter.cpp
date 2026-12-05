#include "app/CommandRouter.h"

#include <cstring>
#include "commands/system_commands.h"
#include "commands/wifi_commands.h"
#include "commands/deauth_commands.h"
#include "commands/sniff_commands.h"
#include "commands/wps_commands.h"
#include "commands/portal_commands.h"
#include "commands/network_commands.h"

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
    {"START_SNIFF", handleStartSniffCommand},
    {"STOP_SNIFF", handleStopSniffCommand},
    {"START_CLIENT_DETECT", handleStartClientDetectCommand},
    {"STOP_CLIENT_DETECT", handleStopClientDetectCommand},
    {"START_HIDDEN_AP", handleStartHiddenApCommand},
    {"STOP_HIDDEN_AP", handleStopHiddenApCommand},
    {"HIDDEN_AP_FORCE_RECONNECT", handleHiddenApForceReconnectCommand},
    {"WPS_PIXIE_ATTEMPT", handleWpsPixieAttemptCommand},
    {"WPS_PIXIE_CONTINUE", handleWpsPixieContinueCommand},
    {"WPS_PIXIE_STOP", handleWpsPixieStopCommand},
    {"WPS_LOCK_SCAN", handleWpsLockScanCommand},
    {"WPS_ATTEMPT_DETECT_START", handleWpsAttemptDetectStartCommand},
    {"WPS_ATTEMPT_DETECT_STOP", handleWpsAttemptDetectStopCommand},
    {"WPS_ATTEMPT_DETECT_STATUS", handleWpsAttemptDetectStatusCommand},
#if NRSUITE_ENABLE_PORTAL
    {"START_PORTAL", handleStartPortalCommand},
    {"STOP_PORTAL", handleStopPortalCommand},
    {"RESET_HTML", handleResetHtmlCommand},
    {"SET_HTML_CHUNK", handleSetHtmlChunkCommand},
    {"PORTAL_STATUS", handlePortalStatusCommand},
    {"PORTAL_VISITORS", handlePortalVisitorsCommand},
    {"PORTAL_VISITOR_KICK", handlePortalVisitorKickCommand},
#endif
#if NRSUITE_ENABLE_NETWORK_MODE
    {"NETWORK_MODE_STATUS", handleNetworkModeStatusCommand},
    {"NETWORK_MODE_START", handleNetworkModeStartCommand},
    {"NETWORK_MODE_STOP", handleNetworkModeStopCommand},
    {"NETWORK_API_KEY_ROTATE", handleNetworkApiKeyRotateCommand},
    {"NETWORK_API_KEY_CLEAR", handleNetworkApiKeyClearCommand},
#endif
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
