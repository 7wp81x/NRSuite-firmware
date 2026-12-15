#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "BridgeProtocol.h"

namespace protocol_response {

/** Serialize and send a complete response document. */
void sendJson(BridgeProtocol& proto, uint8_t id, JsonDocument& doc);

/** Send the canonical successful response shape. */
void sendOk(BridgeProtocol& proto, uint8_t id, const char* msg = nullptr);

/** Send the canonical error response shape. */
void sendError(BridgeProtocol& proto, uint8_t id, const char* msg);

/** Send a named event document through the bridge. */
void sendEvent(BridgeProtocol& proto, const char* type, JsonDocument& doc);

}  // namespace protocol_response
