#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "app/CommandRouter.h"

bool handleStatusCommand(uint8_t id, JsonDocument& doc,
                         CommandContext& context);
