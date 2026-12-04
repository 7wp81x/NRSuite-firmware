#include "commands/system_commands.h"

bool handlePingCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    (void)doc;
    JsonDocument response;
    response["ok"] = true;
    response["msg"] = "pong";
    response["transport"] = context.proto.activeTransportName();
    String json;
    serializeJson(response, json);
    context.proto.sendRaw(
        TYPE_RESP, id, reinterpret_cast<const uint8_t*>(json.c_str()),
        json.length());
    return true;
}

bool handleRebootCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    (void)doc;
    // Reboot is never automatic. Acknowledge first, drain the active transport,
    // and then restart so the host receives deterministic feedback before USB
    // re-enumerates.
    context.proto.sendResp(id, true, "rebooting");
    context.proto.flushActive();
    delay(250);
    ESP.restart();
    return true;
}
