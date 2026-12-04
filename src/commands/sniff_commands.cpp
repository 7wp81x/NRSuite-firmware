#include "commands/sniff_commands.h"

#include <esp_wifi.h>

#include "app/AppContext.h"
#include "core/mac_utils.h"
#include "core/regulatory.h"
#include "core/wifi_band.h"
#include "core/wifi_channels.h"
#include "hidden_ap.h"
#include "protocol/Response.h"
#include "sniffer.h"

bool handleStartSniffCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.radioIdle();  // stop beacon / portal / prior sniff before starting

        const char* band = doc["args"]["band"] | "auto";
        WifiBandMode bandMode = WifiBandMode::BAND_2G;
        String bandError;
        if (!wifi_band::configure(band, bandMode, bandError)) {
            context.proto.sendResp(id, false, bandError.c_str());
            return true;
        }

        const char* mode      = doc["args"]["mode"] | "fixed";
        bool        eapolOnly = doc["args"]["eapol_only"] | false;
        bool        allBeacons = doc["args"]["all_beacons"] | false;
        const char* bssidStr  = doc["args"]["bssid"] | "";
        const bool allow5ghz = bandMode != WifiBandMode::BAND_2G;

        uint8_t bssid[6];
        bool hasBssid = mac_utils::parse(bssidStr, bssid);
        context.sniffer.setEapolFilter(eapolOnly, hasBssid ? bssid : nullptr, allBeacons);

        bool ok;
        if (strcmp(mode, "hop") == 0) {
            uint16_t interval = doc["args"]["interval_ms"] | 300;
            ok = context.sniffer.startHop(interval, allow5ghz);
        } else {
            uint8_t channel = doc["args"]["channel"] | 1;
            if (!wifi_channels::isValidChannel(channel)) {
                context.proto.sendResp(id, false, "invalid channel");
                return true;
            }
            String regulatoryError;
            if (!regulatory::validateChannel(channel, regulatoryError)) {
                context.proto.sendResp(id, false, regulatoryError.c_str());
                return true;
            }
            ok = context.sniffer.startFixed(channel, allow5ghz);
        }

        context.proto.sendResp(id, ok, ok ? "sniffing started" : "invalid channel");
    
    return true;
}

bool handleStopSniffCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        SniffStats s = context.sniffer.stats();
        if (context.sniffer.active()) {
            context.sniffer.stop();
        } else {
            esp_wifi_set_promiscuous(false);
        }
        JsonDocument resp;
        resp["ok"]       = true;
        resp["captured"] = s.captured;
        resp["sent"]     = s.sent;
        resp["dropped"]  = s.dropped;
        String json; serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handleStartClientDetectCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.radioIdle();

        const char* band = doc["args"]["band"] | "auto";
        WifiBandMode bandMode = WifiBandMode::BAND_2G;
        String bandError;
        if (!wifi_band::configure(band, bandMode, bandError)) {
            context.proto.sendResp(id, false, bandError.c_str());
            return true;
        }
        const bool allow5ghz = bandMode != WifiBandMode::BAND_2G;

        const char* mode = doc["args"]["mode"] | "fixed";
        bool ok;
        if (strcmp(mode, "hop") == 0) {
            uint16_t interval = doc["args"]["interval_ms"] | 300;
            ok = context.sniffer.startClientHop(interval, allow5ghz);
        } else {
            uint8_t channel = doc["args"]["channel"] | 1;
            if (!wifi_channels::isValidChannel(channel)) {
                context.proto.sendResp(id, false, "invalid channel");
                return true;
            }
            String regulatoryError;
            if (!regulatory::validateChannel(channel, regulatoryError)) {
                context.proto.sendResp(id, false, regulatoryError.c_str());
                return true;
            }
            ok = context.sniffer.startClientFixed(channel, allow5ghz);
        }

        context.proto.sendResp(id, ok, ok ? "client detection started" : "invalid channel");
    
    return true;
}

bool handleStopClientDetectCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        if (context.sniffer.active()) {
            context.sniffer.stop();
        } else {
            esp_wifi_set_promiscuous(false);
        }
        SniffStats s = context.sniffer.stats();
        JsonDocument resp;
        resp["ok"]       = true;
        resp["captured"] = s.captured;
        resp["sent"]     = s.sent;
        resp["dropped"]  = s.dropped;
        String json; serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handleStartHiddenApCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.radioIdle();

        const char* band = doc["args"]["band"] | "auto";
        WifiBandMode bandMode = WifiBandMode::BAND_2G;
        String bandError;
        if (!wifi_band::configure(band, bandMode, bandError)) {
            context.proto.sendResp(id, false, bandError.c_str());
            return true;
        }

        HiddenApConfig config;
        const char* mode = doc["args"]["mode"] | "fixed";
        config.hop = strcmp(mode, "hop") == 0;
        config.include5ghz = bandMode != WifiBandMode::BAND_2G;
        config.channel = doc["args"]["channel"] | 1;
        config.intervalMs = doc["args"]["interval_ms"] | 300;
        if (!config.hop) {
            String regulatoryError;
            if (!regulatory::validateChannel(config.channel, regulatoryError)) {
                context.proto.sendResp(id, false, regulatoryError.c_str());
                return true;
            }
        }

        bool ok = context.app.hiddenApDetector.start(config);
        context.proto.sendResp(id, ok, ok ? "hidden AP detection started" : "invalid channel");
    
    return true;
}

bool handleStopHiddenApCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        HiddenApStats hs = context.app.hiddenApDetector.stats();
        context.app.hiddenApDetector.stop();
        JsonDocument resp;
        resp["ok"]        = true;
        resp["hidden"]    = hs.hiddenSeen;
        resp["candidates"]= hs.candidates;
        resp["resolved"]  = hs.resolved;
        resp["sent"]      = hs.sent;
        resp["dropped"]   = hs.dropped;
        String json; serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handleHiddenApForceReconnectCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        const char* bssidStr  = doc["args"]["bssid"]  | "";
        const char* clientStr = doc["args"]["client"] | "FF:FF:FF:FF:FF:FF";
        uint8_t bssid[6] = {0};
        uint8_t client[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

        if (!mac_utils::parse(bssidStr, bssid)) {
            context.proto.sendResp(id, false, "invalid bssid");
            return true;
        }
        mac_utils::parse(clientStr, client);

        uint8_t  channel   = doc["args"]["channel"] | 1;
        uint16_t count     = doc["args"]["count"] | 5;
        uint16_t interval  = doc["args"]["interval_ms"] | 60;
        uint8_t  reason    = doc["args"]["reason"] | 7;

        bool ok = context.app.hiddenApDetector.forceReconnect(
            bssid, client, channel, count, interval, reason
        );
        context.proto.sendResp(id, ok, ok ? "reconnect burst sent" : "hidden AP detector not active or TX failed");
    
    return true;
}
