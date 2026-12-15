#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "app/CommandRouter.h"

bool handleStartPortalCommand(uint8_t id, JsonDocument& doc,
                              CommandContext& context);
bool handleStopPortalCommand(uint8_t id, JsonDocument& doc,
                             CommandContext& context);
bool handleResetHtmlCommand(uint8_t id, JsonDocument& doc,
                            CommandContext& context);
bool handleSetHtmlChunkCommand(uint8_t id, JsonDocument& doc,
                               CommandContext& context);
bool handlePortalStatusCommand(uint8_t id, JsonDocument& doc,
                               CommandContext& context);
bool handlePortalVisitorsCommand(uint8_t id, JsonDocument& doc,
                                 CommandContext& context);
bool handlePortalVisitorKickCommand(uint8_t id, JsonDocument& doc,
                                    CommandContext& context);
