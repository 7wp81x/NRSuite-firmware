#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "app/CommandRouter.h"

bool handleStartMscCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleMscListCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleMscReadCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleMscWriteCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleMscDeleteCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleMscSpaceCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleMscSetupCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleSetFileChunkCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleStartBadusbCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handlePinRangeStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handlePinRangeStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handlePinRangeClearCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handlePinRangeStatusCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handlePinWordlistResetCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handlePinWordlistChunkCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
