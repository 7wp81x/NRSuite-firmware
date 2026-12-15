#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "app/CommandRouter.h"

bool handleIrStatusCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleIrSetPinsCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleIrRxStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleIrRxStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleIrTxStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleIrTxRawCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
