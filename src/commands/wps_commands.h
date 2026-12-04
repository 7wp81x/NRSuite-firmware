#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "app/CommandRouter.h"

bool handleWpsPixieAttemptCommand(uint8_t id, JsonDocument& doc,
                                  CommandContext& context);
bool handleWpsPixieContinueCommand(uint8_t id, JsonDocument& doc,
                                   CommandContext& context);
bool handleWpsPixieStopCommand(uint8_t id, JsonDocument& doc,
                               CommandContext& context);
bool handleWpsLockScanCommand(uint8_t id, JsonDocument& doc,
                              CommandContext& context);
bool handleWpsAttemptDetectStartCommand(uint8_t id, JsonDocument& doc,
                                        CommandContext& context);
bool handleWpsAttemptDetectStopCommand(uint8_t id, JsonDocument& doc,
                                       CommandContext& context);
bool handleWpsAttemptDetectStatusCommand(uint8_t id, JsonDocument& doc,
                                         CommandContext& context);
