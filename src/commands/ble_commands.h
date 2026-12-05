#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "app/CommandRouter.h"

bool handleBleScanStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBleScanStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBleProfileStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBleProfileStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBleStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBleStatusCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBleStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBleRunScriptCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBleStopScriptCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBleKeyDownCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBleKeyUpCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBleKeyTapCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBleTypeTextCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBleMouseMoveCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBleMouseScrollCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBleMouseButtonCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBleMouseReleaseCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBleReleaseAllCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBlePinAdvertiseStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBlePinAdvertiseStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBlePinStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBlePinPauseCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBlePinResumeCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBlePinStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBlePinNextCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBlePinPrevCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBlePinClearCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBlePinStatusCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBlePinForgetBondCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBlePinDisconnectCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBlePinWordlistResetCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleBlePinWordlistChunkCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
