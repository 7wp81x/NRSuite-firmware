#include "network_mode.h"

#if NRSUITE_ENABLE_NETWORK_MODE

#include "commands/network_commands.h"

#include <Arduino.h>
#include <ArduinoJson.h>

#include <cstring>

#include "app/AppContext.h"
#include "network_mode.h"
#include "protocol/Response.h"

bool handleNetworkModeStatusCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        JsonDocument resp;
        resp["ok"] = true;
        context.app.networkMode->appendStatus(resp);
        String json;
        serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handleNetworkModeStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.radioIdle();
        const char* mode = doc["args"]["mode"] | "ap";
        const char* ssid = doc["args"]["ssid"] | "";
        const char* password = doc["args"]["password"] | "";
        const int channel = doc["args"]["channel"] | 6;
        const bool hidden = doc["args"]["hidden"] | false;
        // Web Mode is persistent by design. An explicit NETWORK_MODE_STOP
        // clears the boot flag; start always re-arms it.
        const bool autoStart = true;
        String error;
        bool ok = false;
        if (strcmp(mode, "ap") == 0) {
            ok = context.app.networkMode->startAccessPoint(
                ssid, password, (uint8_t)channel, hidden, autoStart, error);
        } else if (strcmp(mode, "sta") == 0) {
            ok = context.app.networkMode->startStation(ssid, password, autoStart, error);
        } else {
            error = "invalid_mode";
        }
        JsonDocument resp;
        resp["ok"] = ok;
        if (!ok) resp["error"] = error;
        context.app.networkMode->appendStatus(resp);
        String json;
        serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handleNetworkModeStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.app.networkMode->stop(true);
        JsonDocument resp;
        resp["ok"] = true;
        context.app.networkMode->appendStatus(resp);
        String json;
        serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handleNetworkApiKeyRotateCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        String token;
        String keyId;
        String error;
        const bool ok = context.app.networkMode->rotateApiKey(token, keyId, error);
        JsonDocument resp;
        resp["ok"] = ok;
        if (!ok) {
            resp["error"] = error;
        } else {
            // Returned exactly once over the trusted USB transport. Never log
            // this value or include it in generic STATUS output.
            resp["api_key"] = token;
            resp["key_id"] = keyId;
        }
        context.app.networkMode->appendStatus(resp);
        String json;
        serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handleNetworkApiKeyClearCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        const bool ok = context.app.networkMode->clearApiKey();
        JsonDocument resp;
        resp["ok"] = ok;
        context.app.networkMode->appendStatus(resp);
        String json;
        serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

#endif  // NRSUITE_ENABLE_NETWORK_MODE
