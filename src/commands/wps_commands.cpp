#include "commands/wps_commands.h"

#include <Arduino.h>
#include <ArduinoJson.h>
#include <esp_wifi.h>

#include <algorithm>
#include <cstdio>

#include "app/AppContext.h"
#include "core/mac_utils.h"
#include "core/regulatory.h"
#include "core/wifi_band.h"
#include "core/wifi_channels.h"
#include "protocol/Response.h"
#include "scan_results.h"
#include "modules/wifi_scan/WifiScanService.h"
#include "wps_attempt_detector.h"
#include "wps_lock_detector.h"
#include "wps_pixie.h"

bool handleWpsPixieAttemptCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        if (!wpsPixieSupported()) {
            context.proto.sendResp(id, false, "wps_pixie_not_supported");
            return true;
        }
        String bssid = doc["args"]["bssid"] | "";
        String ssid = doc["args"]["ssid"] | "";
        String pin = doc["args"]["pin"] | "";
        String runId = doc["args"]["run_id"] | "";
        const bool captureOnly = doc["args"]["capture_only"] | false;
        const bool reuseMac = doc["args"]["reuse_mac"] | false;
        int channel = doc["args"]["channel"] | 0;
        bssid.trim();
        bssid.toUpperCase();
        ssid.trim();
        pin.trim();
        if (runId.isEmpty()) {
            char idBuffer[24];
            snprintf(idBuffer, sizeof(idBuffer), "wps%08x", (unsigned)esp_random());
            runId = idBuffer;
        }
        if (bssid.isEmpty() || ssid.isEmpty() || pin.isEmpty() || channel < 1 || channel > 177) {
            context.proto.sendResp(id, false, "invalid WPS target or PIN");
            return true;
        }

        context.stopAllModules();
        String error;
        if (!context.app.wpsPixie.startAttempt(
                bssid, ssid, (uint8_t)channel, pin, runId, captureOnly, reuseMac, error)) {
            JsonDocument resp;
            resp["ok"] = false;
            resp["error"] = error;
            resp["free_heap"] = ESP.getFreeHeap();
            resp["largest_block"] = ESP.getMaxAllocHeap();
            String json;
            serializeJson(resp, json);
            context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
            return true;
        }

        JsonDocument resp;
        resp["ok"] = true;
        resp["run_id"] = runId;
        String json;
        serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handleWpsPixieContinueCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        String runId = doc["args"]["run_id"] | "";
        String pin = doc["args"]["pin"] | "";
        runId.trim();
        pin.trim();
        String error;
        if (!context.app.wpsPixie.continueWithRecoveredPin(runId, pin, error)) {
            JsonDocument resp;
            resp["ok"] = false;
            resp["error"] = error;
            String json;
            serializeJson(resp, json);
            context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
            return true;
        }
        JsonDocument resp;
        resp["ok"] = true;
        String json;
        serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handleWpsPixieStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.app.wpsPixie.stop();
        JsonDocument resp;
        resp["ok"] = true;
        String json;
        serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handleWpsLockScanCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        const char* band = doc["args"]["band"] | "auto";
        WifiBandMode bandMode = WifiBandMode::BAND_2G;
        String bandError;
        if (!wifi_band::configure(band, bandMode, bandError)) {
            context.proto.sendResp(id, false, bandError.c_str());
            return true;
        }
        uint16_t dwellMs = doc["args"]["dwell_ms"] | 120;
        dwellMs = (uint16_t)constrain(dwellMs, 60, 1000);
        const bool pullResults = doc["args"]["pull_results"] | false;
        const bool includeNonWps = doc["args"]["include_non_wps"] | false;
        uint32_t scanId = 0;
        if (pullResults) {
            scanId = context.wifiScan.nextScanId();
            context.scanResults.begin(ScanResultStore::Kind::Wps, scanId);
        }
        context.radioIdle();
        const int scannedCount = context.app.wpsLockDetector.scan(
            bandMode != WifiBandMode::BAND_2G,
            dwellMs,
            !pullResults,
            includeNonWps
        );
        int reportedCount = scannedCount;
        if (pullResults) {
            context.app.wpsLockDetector.appendResults(context.scanResults);
            reportedCount = (int)context.scanResults.count();
        }
        JsonDocument resp;
        resp["ok"] = true;
        resp["count"] = reportedCount;
        resp["scanned"] = scannedCount;
        if (pullResults) {
            resp["scan_id"] = scanId;
            resp["kind"] = "wps";
            resp["include_non_wps"] = includeNonWps;
            resp["truncated"] = scannedCount > reportedCount;
        }
        String json;
        serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handleWpsAttemptDetectStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        const char* band = doc["args"]["band"] | "auto";
        WifiBandMode bandMode = WifiBandMode::BAND_2G;
        String bandError;
        if (!wifi_band::configure(band, bandMode, bandError)) {
            context.proto.sendResp(id, false, bandError.c_str());
            return true;
        }

        uint8_t channels[64] = {};
        size_t channelCount = 0;
        JsonArray channelsArray = doc["args"]["channels"].as<JsonArray>();
        for (JsonVariant value : channelsArray) {
            const uint8_t channel = value.as<uint8_t>();
            if (!wifi_channels::isValidChannel(channel)) {
                context.proto.sendResp(id, false, "invalid channel");
                return true;
            }
            String regulatoryError;
            if (!regulatory::validateChannel(channel, regulatoryError)) {
                context.proto.sendResp(id, false, regulatoryError.c_str());
                return true;
            }
            bool duplicate = false;
            for (size_t existing = 0; existing < channelCount; ++existing) {
                if (channels[existing] == channel) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate && channelCount < sizeof(channels)) {
                channels[channelCount++] = channel;
            }
        }

        uint8_t targets[32][6] = {};
        size_t targetCount = 0;
        JsonArray targetsArray = doc["args"]["targets"].as<JsonArray>();
        for (JsonVariant value : targetsArray) {
            const char* bssidStr = value.as<const char*>();
            if (bssidStr == nullptr || targetCount >= 32) continue;
            if (mac_utils::parse(bssidStr, targets[targetCount])) {
                targetCount++;
            }
        }

        uint16_t hopIntervalMs = doc["args"]["interval_ms"] | 300;
        context.radioIdle();
        const bool ok = context.app.wpsAttemptDetector.start(
            channelCount > 0 ? channels : nullptr,
            channelCount,
            targetCount > 0 ? &targets[0][0] : nullptr,
            targetCount,
            hopIntervalMs,
            bandMode != WifiBandMode::BAND_2G
        );
        JsonDocument resp;
        resp["ok"] = ok;
        if (ok) {
            resp["active"] = true;
            resp["hopping"] = context.app.wpsAttemptDetector.hopping();
            resp["channel"] = context.app.wpsAttemptDetector.channel();
            resp["channels"] = channelCount;
            resp["targets"] = targetCount;
            resp["interval_ms"] = hopIntervalMs;
        } else {
            resp["error"] = "wps_attempt_detect_start_failed";
        }
        String json;
        serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handleWpsAttemptDetectStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.app.wpsAttemptDetector.stop();
        JsonDocument resp;
        resp["ok"] = true;
        resp["sessions"] = context.app.wpsAttemptDetector.sessionCount();
        resp["frames"] = context.app.wpsAttemptDetector.frameCount();
        String json;
        serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handleWpsAttemptDetectStatusCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        JsonDocument resp;
        resp["ok"] = true;
        resp["active"] = context.app.wpsAttemptDetector.active();
        resp["channel"] = context.app.wpsAttemptDetector.channel();
        resp["hopping"] = context.app.wpsAttemptDetector.hopping();
        resp["sessions"] = context.app.wpsAttemptDetector.sessionCount();
        resp["frames"] = context.app.wpsAttemptDetector.frameCount();
        String json;
        serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}
