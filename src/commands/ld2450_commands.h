#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "app/CommandRouter.h"

void loadLd2450Config();
void emitLd2450Events();
void ld2450BootStart();

bool handleLd2450SetConfigCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleLd2450StartCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleLd2450StopCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
bool handleLd2450StatusCommand(uint8_t id, JsonDocument& doc, CommandContext& context);
