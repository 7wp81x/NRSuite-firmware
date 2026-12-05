#pragma once

#include <Arduino.h>
#include "BridgeProtocol.h"

struct AppContext;

namespace status_service {
void sendStatusResponse(AppContext& app, BridgeProtocol& proto, uint8_t id);
}
