#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "app/CommandRouter.h"

bool handleStartSniffCommand(uint8_t id, JsonDocument& doc,
                             CommandContext& context);
bool handleStopSniffCommand(uint8_t id, JsonDocument& doc,
                            CommandContext& context);
bool handleStartClientDetectCommand(uint8_t id, JsonDocument& doc,
                                    CommandContext& context);
bool handleStopClientDetectCommand(uint8_t id, JsonDocument& doc,
                                   CommandContext& context);
bool handleStartHiddenApCommand(uint8_t id, JsonDocument& doc,
                                CommandContext& context);
bool handleStopHiddenApCommand(uint8_t id, JsonDocument& doc,
                               CommandContext& context);
bool handleHiddenApForceReconnectCommand(uint8_t id, JsonDocument& doc,
                                         CommandContext& context);
