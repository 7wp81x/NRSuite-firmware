#include "commands/ir_commands.h"

#include <Arduino.h>
#include <ArduinoJson.h>

#include "app/AppContext.h"
#include "ir_remote.h"
#include "protocol/Response.h"

namespace {
void sendIrStatusResp(CommandContext& context, uint8_t id, bool ok,
                      const char* msg = nullptr) {
    JsonDocument resp;
    resp["ok"] = ok;
    if (msg != nullptr) resp["msg"] = msg;
    context.app.irRemote.appendStatus(resp);
    context.app.irRemote.appendPinOptions(resp);
    protocol_response::sendJson(context.proto, id, resp);
}
}  // namespace

bool handleIrStatusCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        sendIrStatusResp(context, id, true, "ir status");
    
    return true;
}

bool handleIrSetPinsCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        const int txGpio = doc["args"]["tx_gpio"] | -1;
        const int rxGpio = doc["args"]["rx_gpio"] | -1;
        String error;
        if (!context.app.irRemote.setPins(txGpio, rxGpio, error)) {
            sendIrStatusResp(context, id, false, error.c_str());
        } else {
            sendIrStatusResp(context, id, true, "ir pins saved");
        }
    
    return true;
}

bool handleIrRxStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        String error;
        if (!context.app.irRemote.startRx(error)) {
            sendIrStatusResp(context, id, false, error.c_str());
        } else {
            sendIrStatusResp(context, id, true, "ir rx started");
        }
    
    return true;
}

bool handleIrRxStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.app.irRemote.stopRx();
        sendIrStatusResp(context, id, true, "ir rx stopped");
    
    return true;
}

bool handleIrTxStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.app.irRemote.stopTx();
        sendIrStatusResp(context, id, true, "ir tx stopped");
    
    return true;
}

bool handleIrTxRawCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        const uint32_t frequencyHz = doc["args"]["frequency_hz"] | 38000;
        const int repeat = doc["args"]["repeat"] | 1;
        JsonArray timings = doc["args"]["timings_us"].as<JsonArray>();
        String error;
        size_t timingCount = 0;
        if (!context.app.irRemote.transmitRaw(frequencyHz, repeat, timings, error, timingCount)) {
            sendIrStatusResp(context, id, false, error.c_str());
        } else {
            JsonDocument resp;
            resp["ok"] = true;
            resp["msg"] = "ir tx sent";
            resp["timings"] = timingCount;
            context.app.irRemote.appendStatus(resp);
            String json;
            serializeJson(resp, json);
            context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
        }
    
    return true;
}
