#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "app/CommandRouter.h"

bool handleNetworkModeStatusCommand(uint8_t id, JsonDocument& doc,
                                    CommandContext& context);
bool handleNetworkModeStartCommand(uint8_t id, JsonDocument& doc,
                                   CommandContext& context);
bool handleNetworkModeStopCommand(uint8_t id, JsonDocument& doc,
                                  CommandContext& context);
bool handleNetworkApiKeyRotateCommand(uint8_t id, JsonDocument& doc,
                                      CommandContext& context);
bool handleNetworkApiKeyClearCommand(uint8_t id, JsonDocument& doc,
                                     CommandContext& context);
