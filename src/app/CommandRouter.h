#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "BridgeProtocol.h"

struct CommandContext {
    BridgeProtocol& proto;
    void (*stopAllModules)();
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
