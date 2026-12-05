#pragma once

#include <Arduino.h>

namespace platform {

const char* firmwareVersion();
const char* chipName();
String deviceId();
bool readChipTemperatureC(float& outCelsius);

}  // namespace platform
