#include "commands/rfid_commands.h"

#include <Arduino.h>
#include <ArduinoJson.h>

#include "app/AppContext.h"
#include "pn532_nfc.h"
#include "protocol/Response.h"

namespace {
void sendRfidStatusResp(CommandContext& context, uint8_t id, bool ok,
                        const char* msg = nullptr,
                        const String* detail = nullptr) {
    JsonDocument resp;
    resp["ok"] = ok;
    if (msg != nullptr) resp["msg"] = msg;
    if (detail != nullptr && !detail->isEmpty()) resp["detail"] = *detail;
    context.app.pn532Nfc.appendStatus(resp);
    protocol_response::sendJson(context.proto, id, resp);
}
}  // namespace

bool handleRfidStatusCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        String detail;
        if (!context.app.pn532Nfc.connected() && context.app.pn532Nfc.configured()) {
            context.app.pn532Nfc.ensureConnected(detail);
        }
        sendRfidStatusResp(context, 
            id,
            true,
            detail.isEmpty() ? "rfid status" : detail.c_str(),
            &detail
        );
    
    return true;
}

bool handleRfidSetConfigCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        const char* interfaceName = doc["args"]["interface"] | "i2c";
        const int sdaGpio = doc["args"]["sda_gpio"] | -1;
        const int sclGpio = doc["args"]["scl_gpio"] | -1;
        String error;
        const bool configSaved = context.app.pn532Nfc.setConfig(
            interfaceName,
            sdaGpio,
            sclGpio,
            error
        );
        JsonDocument resp;
        resp["ok"] = configSaved;
        resp["config_saved"] = configSaved;
        resp["detection_ok"] = context.app.pn532Nfc.connected();
        if (!configSaved) {
            resp["msg"] = error;
        } else if (!context.app.pn532Nfc.connected() && !error.isEmpty()) {
            resp["msg"] = String("Configuration saved, but ") + error;
        } else {
            resp["msg"] = "rfid config saved";
        }
        context.app.pn532Nfc.appendStatus(resp);
        String json;
        serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handleRfidScanStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        String error;
        const bool ok = context.app.pn532Nfc.startScan(error);
        sendRfidStatusResp(context, id, ok, ok ? "rfid scanning started" : error.c_str());
    
    return true;
}

bool handleRfidScanStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.app.pn532Nfc.stopScan();
        sendRfidStatusResp(context, id, true, "rfid scanning stopped");
    
    return true;
}
