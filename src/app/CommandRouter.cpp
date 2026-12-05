#include "app/CommandRouter.h"

#include <cstring>
#include "commands/system_commands.h"
#include "commands/status_commands.h"
#include "commands/wifi_commands.h"
#include "commands/deauth_commands.h"
#include "commands/sniff_commands.h"
#include "commands/wps_commands.h"
#include "commands/portal_commands.h"
#include "commands/network_commands.h"
#include "commands/ble_commands.h"
#include "commands/storage_commands.h"
#include "commands/ir_commands.h"
#include "commands/rfid_commands.h"
#include "commands/ld2450_commands.h"
#include "commands/beacon_commands.h"
#include "commands/mesh_commands.h"

// These headers define the target capability defaults used by the route guards.
#include "ble_hid.h"
#include "network_mode.h"
#include "portal.h"

namespace {
struct CommandPrefixRoute {
    const char* prefix;
    RoutedCommandHandler handler;
};

constexpr CommandPrefixRoute kCommandPrefixRoutes[] = {
    {"MESH_", handleMeshCommand},
};

constexpr CommandRoute kCommandRoutes[] = {
    {"STATUS", handleStatusCommand},
    {"HEAP", handleStatusCommand},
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
#ifdef ENABLE_BLE_HID
    {"BLE_SCAN_START", handleBleScanStartCommand},
    {"BLE_SCAN_STOP", handleBleScanStopCommand},
    {"BLE_PROFILE_START", handleBleProfileStartCommand},
    {"BLE_PROFILE_STOP", handleBleProfileStopCommand},
    {"BLE_START", handleBleStartCommand},
    {"BLE_STATUS", handleBleStatusCommand},
    {"BLE_STOP", handleBleStopCommand},
    {"BLE_RUN_SCRIPT", handleBleRunScriptCommand},
    {"BLE_STOP_SCRIPT", handleBleStopScriptCommand},
    {"BLE_KEY_DOWN", handleBleKeyDownCommand},
    {"BLE_KEY_UP", handleBleKeyUpCommand},
    {"BLE_KEY_TAP", handleBleKeyTapCommand},
    {"BLE_TYPE_TEXT", handleBleTypeTextCommand},
    {"BLE_MOUSE_MOVE", handleBleMouseMoveCommand},
    {"BLE_MOUSE_SCROLL", handleBleMouseScrollCommand},
    {"BLE_MOUSE_BUTTON", handleBleMouseButtonCommand},
    {"BLE_MOUSE_RELEASE", handleBleMouseReleaseCommand},
    {"BLE_RELEASE_ALL", handleBleReleaseAllCommand},
    {"BLE_PIN_ADVERTISE_START", handleBlePinAdvertiseStartCommand},
    {"BLE_PIN_ADVERTISE_STOP", handleBlePinAdvertiseStopCommand},
    {"BLE_PIN_START", handleBlePinStartCommand},
    {"BLE_PIN_PAUSE", handleBlePinPauseCommand},
    {"BLE_PIN_RESUME", handleBlePinResumeCommand},
    {"BLE_PIN_STOP", handleBlePinStopCommand},
    {"BLE_PIN_NEXT", handleBlePinNextCommand},
    {"BLE_PIN_PREV", handleBlePinPrevCommand},
    {"BLE_PIN_CLEAR", handleBlePinClearCommand},
    {"BLE_PIN_STATUS", handleBlePinStatusCommand},
    {"BLE_PIN_FORGET_BOND", handleBlePinForgetBondCommand},
    {"BLE_PIN_DISCONNECT", handleBlePinDisconnectCommand},
    {"BLE_PIN_WORDLIST_RESET", handleBlePinWordlistResetCommand},
    {"BLE_PIN_WORDLIST_CHUNK", handleBlePinWordlistChunkCommand},
#endif
    {"START_MSC", handleStartMscCommand},
    {"MSC_LIST", handleMscListCommand},
    {"MSC_READ", handleMscReadCommand},
    {"MSC_WRITE", handleMscWriteCommand},
    {"MSC_DELETE", handleMscDeleteCommand},
    {"MSC_SPACE", handleMscSpaceCommand},
    {"MSC_SETUP", handleMscSetupCommand},
    {"SET_FILE_CHUNK", handleSetFileChunkCommand},
    {"START_BADUSB", handleStartBadusbCommand},
    {"PIN_RANGE_START", handlePinRangeStartCommand},
    {"PIN_RANGE_STOP", handlePinRangeStopCommand},
    {"PIN_RANGE_CLEAR", handlePinRangeClearCommand},
    {"PIN_RANGE_STATUS", handlePinRangeStatusCommand},
    {"PIN_WORDLIST_RESET", handlePinWordlistResetCommand},
    {"PIN_WORDLIST_CHUNK", handlePinWordlistChunkCommand},
    {"IR_STATUS", handleIrStatusCommand},
    {"IR_SET_PINS", handleIrSetPinsCommand},
    {"IR_RX_START", handleIrRxStartCommand},
    {"IR_RX_STOP", handleIrRxStopCommand},
    {"IR_TX_STOP", handleIrTxStopCommand},
    {"IR_TX_RAW", handleIrTxRawCommand},
    {"RFID_STATUS", handleRfidStatusCommand},
    {"RFID_SET_CONFIG", handleRfidSetConfigCommand},
    {"RFID_SCAN_START", handleRfidScanStartCommand},
    {"RFID_SCAN_STOP", handleRfidScanStopCommand},
    {"LD2450_SET_CONFIG", handleLd2450SetConfigCommand},
    {"LD2450_START", handleLd2450StartCommand},
    {"LD2450_STOP", handleLd2450StopCommand},
    {"LD2450_STATUS", handleLd2450StatusCommand},
    {"START_BEACON", handleStartBeaconCommand},
    {"STOP_BEACON", handleStopBeaconCommand},
    {"BEACON_STATUS", handleBeaconStatusCommand},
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
    for (const CommandPrefixRoute& route : kCommandPrefixRoutes) {
        if (std::strncmp(command, route.prefix,
                         std::strlen(route.prefix)) == 0) {
            return route.handler(id, doc, context);
        }
    }
    return false;
}
