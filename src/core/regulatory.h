#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>

namespace regulatory {

bool isChannelAllowedByCountry(uint8_t channel);
bool validateChannel(uint8_t channel, String& error);
void appendAllowedWifiChannels(JsonDocument& doc);
void applyStoredWifiCountry();

}  // namespace regulatory
