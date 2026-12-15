#include "commands/system_commands.h"

#include <Preferences.h>
#include <esp_wifi.h>
#include "core/regulatory.h"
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

bool handleSetCountryCommand(uint8_t id, JsonDocument& doc,
                             CommandContext& context) {
    String requested = doc["args"]["country"] | "";
    requested.trim();
    requested.toUpperCase();
    if (requested.length() != 2) {
        context.proto.sendResp(id, false, "country code must be two characters");
        return true;
    }

    const esp_err_t err = esp_wifi_set_country_code(requested.c_str(), false);
    if (err != ESP_OK) {
        String message = "country rejected: ";
        message += esp_err_to_name(err);
        context.proto.sendResp(id, false, message.c_str());
        return true;
    }

    Preferences prefs;
    if (prefs.begin("nrsuite", false)) {
        prefs.putString("wifi_country", requested);
        prefs.end();
    }

    JsonDocument response;
    response["ok"] = true;
    response["country"] = requested;
    regulatory::appendAllowedWifiChannels(response);
    String json;
    serializeJson(response, json);
    context.proto.sendRaw(
        TYPE_RESP, id, reinterpret_cast<const uint8_t*>(json.c_str()),
        json.length());
    return true;
}

bool handleStopAllCommand(uint8_t id, JsonDocument& doc,
                          CommandContext& context) {
    (void)doc;
    context.stopAllModules();
    context.proto.sendResp(id, true, "all modules stopped");
    return true;
}
