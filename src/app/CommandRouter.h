#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "BridgeProtocol.h"
#include "sniffer.h"
#include "scan_results.h"
#include "modules/wifi_scan/WifiScanService.h"

class WifiScanService;
class ScanResultStore;
class Sniffer;
struct AppContext;

struct CommandContext {
    AppContext& app;
    BridgeProtocol& proto;
    void (*stopAllModules)();
    void (*radioIdle)();
    Sniffer& sniffer;
    ScanResultStore& scanResults;
    WifiScanService& wifiScan;
};

using RoutedCommandHandler = bool (*)(uint8_t id, JsonDocument& doc,
                                      CommandContext& context);

struct CommandRoute {
    const char* name;
    RoutedCommandHandler handler;
};

/**
 * Dispatch a command through the static route table.
 *
 * Returns true when a route handled the command. Unrouted commands continue
 * through the legacy dispatcher until their domain is extracted.
 */
bool dispatchRoutedCommand(uint8_t id, JsonDocument& doc,
                           CommandContext& context);
