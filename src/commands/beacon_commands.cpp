#include "commands/beacon_commands.h"

#include <Arduino.h>
#include <ArduinoJson.h>

#include "app/AppContext.h"
#include "beacon.h"
#include "core/regulatory.h"
#include "core/wifi_band.h"
#include "core/wifi_channels.h"
#include "protocol/Response.h"

bool handleStartBeaconCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.radioIdle();  // stop sniff / portal / prior beacon before starting

        const char* band = doc["args"]["band"] | "auto";
        WifiBandMode bandMode = WifiBandMode::BAND_2G;
        String bandError;
        if (!wifi_band::configure(band, bandMode, bandError)) {
            context.proto.sendResp(id, false, bandError.c_str());
            return true;
        }

        const char* ssidsRaw = doc["args"]["ssids"] | "";
        uint8_t  channel     = doc["args"]["channel"] | 1;
        if (!wifi_channels::isValidChannel(channel)) {
            context.proto.sendResp(id, false, "invalid channel");
            return true;
        }
        String regulatoryError;
        if (!regulatory::validateChannel(channel, regulatoryError)) {
            context.proto.sendResp(id, false, regulatoryError.c_str());
            return true;
        }
        uint16_t intervalMs  = doc["args"]["interval_ms"] | 20;
        bool randomize       = doc["args"]["random_bssid"] | true;
        bool hidden          = doc["args"]["hidden"] | false;

        if (ssidsRaw[0] == '\0') {
            context.proto.sendResp(id, false, "missing ssids");
        } else if (!context.app.beacon.start(String(ssidsRaw), channel, intervalMs, randomize, hidden)) {
            context.proto.sendResp(id, false, "invalid channel or empty ssid list");
        } else {
            BeaconStats bs = context.app.beacon.stats();
            JsonDocument resp;
            resp["ok"]      = true;
            resp["ssids"]   = bs.ssids;
            resp["channel"] = bs.channel;
            String json; serializeJson(resp, json);
            context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
        }
    
    return true;
}

bool handleStopBeaconCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        BeaconStats bs = context.app.beacon.stats();
        context.app.beacon.stop();
        JsonDocument resp;
        resp["ok"]   = true;
        resp["sent"] = bs.sent;
        resp["ssids"] = bs.ssids;
        String json; serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handleBeaconStatusCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        BeaconStats bs = context.app.beacon.stats();
        JsonDocument resp;
        resp["ok"]      = true;
        resp["active"]  = context.app.beacon.active();
        resp["ssids"]   = bs.ssids;
        resp["sent"]    = bs.sent;
        resp["channel"] = bs.channel;
        String json; serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}
