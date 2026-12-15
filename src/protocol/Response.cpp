#include "protocol/Response.h"

namespace protocol_response {

void sendJson(BridgeProtocol& proto, uint8_t id, JsonDocument& doc) {
    String json;
    serializeJson(doc, json);
    proto.sendRaw(TYPE_RESP, id,
                  reinterpret_cast<const uint8_t*>(json.c_str()),
                  json.length());
}

void sendOk(BridgeProtocol& proto, uint8_t id, const char* msg) {
    proto.sendResp(id, true, msg);
}

void sendError(BridgeProtocol& proto, uint8_t id, const char* msg) {
    proto.sendResp(id, false, msg);
}

void sendEvent(BridgeProtocol& proto, const char* type, JsonDocument& doc) {
    proto.sendEvent(type, doc);
}

}  // namespace protocol_response
