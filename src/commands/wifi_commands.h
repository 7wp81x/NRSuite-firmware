#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "app/CommandRouter.h"

bool handleWifiScanCommand(uint8_t id, JsonDocument& doc,
                           CommandContext& context);
bool handleScanResultsCommand(uint8_t id, JsonDocument& doc,
                              CommandContext& context);
bool handleSetChannelCommand(uint8_t id, JsonDocument& doc,
                             CommandContext& context);
