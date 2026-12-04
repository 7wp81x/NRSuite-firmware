#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "app/CommandRouter.h"

bool handleDeauthMultiCommand(uint8_t id, JsonDocument& doc,
                              CommandContext& context);
bool handleDeauthBurstCommand(uint8_t id, JsonDocument& doc,
                              CommandContext& context);
bool handleDeauthStopCommand(uint8_t id, JsonDocument& doc,
                             CommandContext& context);
bool handleDeauthCommand(uint8_t id, JsonDocument& doc,
                         CommandContext& context);
bool handleDeauthChannelCaptureCommand(uint8_t id, JsonDocument& doc,
                                       CommandContext& context);
bool handleDeauthDetectStartCommand(uint8_t id, JsonDocument& doc,
                                    CommandContext& context);
bool handleDeauthDetectStopCommand(uint8_t id, JsonDocument& doc,
                                   CommandContext& context);
bool handleDeauthDetectStatusCommand(uint8_t id, JsonDocument& doc,
                                     CommandContext& context);

void stopDeauthRuntime();
bool isDeauthRuntimeActive();
