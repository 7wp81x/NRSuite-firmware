#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "app/CommandRouter.h"

bool handleStartBeaconCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleStopBeaconCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBeaconStatusCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
