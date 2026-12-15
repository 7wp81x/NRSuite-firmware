#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "app/CommandRouter.h"

bool handlePingCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleRebootCommand(uint8_t id, JsonDocument& doc, CommandContext& context);

bool handleSetCountryCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleStopAllCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
