#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "app/CommandRouter.h"

bool handleRfidStatusCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleRfidSetConfigCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleRfidScanStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleRfidScanStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
