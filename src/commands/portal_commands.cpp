#include "portal.h"

#if NRSUITE_ENABLE_PORTAL

#include "commands/portal_commands.h"

#include <Arduino.h>
#include <ArduinoJson.h>
#include <esp_heap_caps.h>
#include <mbedtls/base64.h>

#include <cstdio>
#include <cstring>

#include "app/AppContext.h"
#include "core/mac_utils.h"
#include "core/regulatory.h"
#include "core/wifi_channels.h"
#include "core/wifi_band.h"
#include "portal.h"
#include "portal_visitor_rules.h"
#include "protocol/Response.h"
#include "remote_handshake_capture.h"

bool handleStartPortalCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        // USB-controlled portal sessions do not expose the remote capture API.
        context.app.portal->setApiCaptureEnabled(false);
#if NRSUITE_ENABLE_REMOTE_CAPTURE
        remoteHandshakeCapture.stop();
#endif
        if (!context.app.portal->isHtmlReady()) {
            JsonDocument resp;
            resp["ok"] = false;
            resp["error"] = "html_not_ready";
            resp["msg"] = "portal HTML must be uploaded before starting";
            String json; serializeJson(resp, json);
            context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
            return true;
        }
        context.radioIdle();  // stop sniff / beacon / prior portal before starting

        const char* band = doc["args"]["band"] | "auto";
        WifiBandMode bandMode = WifiBandMode::BAND_2G;
        String bandError;
        if (!wifi_band::configure(band, bandMode, bandError)) {
            context.proto.sendResp(id, false, bandError.c_str());
            return true;
        }

        const char* ssid = doc["args"]["ssid"] | "Home Network";
        uint8_t channel = doc["args"]["channel"] | 6;
        if (!wifi_channels::isValidChannel(channel)) {
            JsonDocument resp;
            resp["ok"] = false;
            resp["error"] = "invalid_channel";
            resp["msg"] = "invalid channel";
            resp["channel"] = channel;
            String json; serializeJson(resp, json);
            context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
            return true;
        }
        String regulatoryError;
        if (!regulatory::validateChannel(channel, regulatoryError)) {
            char cc[4] = {0};
            esp_wifi_get_country_code(cc);
            JsonDocument resp;
            resp["ok"] = false;
            resp["error"] = "regulatory_channel_blocked";
            resp["msg"] = regulatoryError;
            resp["channel"] = channel;
            resp["country"] = cc[0] ? cc : "CH";
            regulatory::appendAllowedWifiChannels(resp);
            String json; serializeJson(resp, json);
            context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
            return true;
        }
        const char* bssidStr = doc["args"]["bssid"] | "";
        const bool showNotice = doc["args"]["show_notice"] | true;
        const bool dnsHijackEnabled = doc["args"]["dns_hijack"] | true;
        const uint16_t idleKickSeconds = portal_visitor::normalizeIdleKickSeconds(
            doc["args"]["idle_kick_seconds"] | portal_visitor::kDefaultIdleKickSeconds
        );

        uint8_t targetBssid[6] = {0};
        bool hasTarget = mac_utils::parse(bssidStr, targetBssid);

        String portalError;
        bool started = context.app.portal->start(
            ssid,
            channel,
            hasTarget ? targetBssid : nullptr,
            showNotice,
            &portalError,
            dnsHijackEnabled,
            idleKickSeconds
        );
        if (started) {
            JsonDocument resp;
            resp["ok"] = true;
            resp["msg"] = "portal started";
            resp["capture_active"] = context.app.portal->isCaptureActive();
            resp["capture_target"] = context.app.portal->hasCaptureTarget();
            resp["dns_up"] = context.app.portal->isDnsActive();
            resp["clients"] = context.app.portal->stationCount();
            context.app.portal->appendVisitorStatus(resp);
            String json; serializeJson(resp, json);
            context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
        } else {
            const bool captureFailure = portalError.indexOf("capture") >= 0;
            const bool htmlFailure = portalError.indexOf("HTML") >= 0;
            JsonDocument resp;
            resp["ok"] = false;
            resp["error"] = htmlFailure
                ? "html_not_ready"
                : (captureFailure ? "capture_start_failed" : "softap_start_failed");
            resp["msg"] = portalError.length() ? portalError : "softAP failed";
            resp["channel"] = channel;
            regulatory::appendAllowedWifiChannels(resp);
            String json; serializeJson(resp, json);
            context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
        }
    
    return true;
}

bool handleStopPortalCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.app.portal->stop();
        context.proto.sendResp(id, true);
    
    return true;
}

bool handleResetHtmlCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        size_t expectedSize = doc["args"]["size"] | 0;
        bool ok = context.app.portal->resetHtml(expectedSize);

        JsonDocument ev;
        ev["type"]      = "html_reset";
        ev["expected"]  = expectedSize;
        ev["ok"]        = ok;
        ev["free_heap"] = ESP.getFreeHeap();
        context.proto.sendEvent("debug", ev);

        context.proto.sendResp(id, ok);
    
    return true;
}

bool handleSetHtmlChunkCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;


        const char* b64data = doc["args"]["data"] | (const char*)nullptr;
        bool last           = doc["args"]["last"]  | false;
        const bool hasOffset = !doc["args"]["offset"].isNull();
        const size_t offset = hasOffset ? doc["args"]["offset"].as<size_t>() : 0;

        if (!b64data) {
            JsonDocument ev;
            ev["type"] = "html_chunk_rejected";
            ev["reason"] = "missing_data";
            ev["offset"] = offset;
            context.proto.sendEvent("debug", ev);
            context.proto.sendResp(id, false, "missing data");
            return true;
        }

        size_t b64len = strlen(b64data);
        size_t outCap = ((b64len + 3) / 4) * 3 + 2;

        // Use heap, not stack
        uint8_t* outBuf = (uint8_t*)heap_caps_malloc(outCap, MALLOC_CAP_8BIT);
        if (!outBuf) {
            JsonDocument ev;
            ev["type"] = "html_chunk_rejected";
            ev["reason"] = "oom";
            ev["offset"] = offset;
            context.proto.sendEvent("debug", ev);
            context.proto.sendResp(id, false, "oom");
            return true;
        }

        size_t outLen = 0;
        int ret = mbedtls_base64_decode(outBuf, outCap, &outLen,
                                        (const unsigned char*)b64data, b64len);
        if (ret == 0) {
            const bool accepted = context.app.portal->setHtmlChunk(outBuf, outLen, last, offset, hasOffset);

            JsonDocument ev;
            ev["type"]          = accepted ? "html_chunk" : "html_chunk_rejected";
            ev["offset"]        = offset;
            ev["len"]           = outLen;
            ev["last"]          = last;
            ev["accepted"]      = accepted;
            ev["html_size"]     = context.app.portal->getBufferSize();
            ev["html_expected"] = context.app.portal->getExpectedSize();
            ev["complete"]      = context.app.portal->isComplete();
            context.proto.sendEvent("debug", ev);

            if (accepted) {
                context.proto.sendResp(id, true);
            } else {
                context.proto.sendResp(id, false, "html chunk rejected");
            }
        } else {
            char msg[40];
            snprintf(msg, sizeof(msg), "b64 fail ret=%d", ret);

            JsonDocument ev;
            ev["type"]   = "html_chunk_rejected";
            ev["reason"] = "decode_failed";
            ev["ret"]    = ret;
            ev["offset"] = offset;
            ev["len"]    = b64len;
            context.proto.sendEvent("debug", ev);

            context.proto.sendResp(id, false, "decode failed");
        }

        heap_caps_free(outBuf);
    
    return true;
}

bool handlePortalStatusCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        JsonDocument resp;
        resp["ok"] = true;
        resp["running"] = context.app.portal->isRunning();
        resp["html_size"] = context.app.portal->getBufferSize();
        resp["html_expected"] = context.app.portal->getExpectedSize();
        resp["html_complete"] = context.app.portal->isComplete();
        resp["capture_active"] = context.app.portal->isCaptureActive();
        resp["capture_target"] = context.app.portal->hasCaptureTarget();
        resp["dns_up"] = context.app.portal->isDnsActive();
        resp["clients"] = context.app.portal->stationCount();
        context.app.portal->appendVisitorStatus(resp);
        String json; serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handlePortalVisitorsCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        JsonDocument resp;
        resp["ok"] = true;
        resp["running"] = context.app.portal->isRunning();
        context.app.portal->appendVisitorStatus(resp);
        JsonArray visitors = resp["visitors"].to<JsonArray>();
        context.app.portal->appendVisitors(visitors);
        String json; serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handlePortalVisitorKickCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        const char* macText = doc["args"]["mac"] | "";
        const char* reason = doc["args"]["reason"] | "manual";
        String result;
        const bool ok = context.app.portal->kickVisitor(macText, reason, result);
        JsonDocument resp;
        resp["ok"] = ok;
        resp["state"] = result;
        resp["mac"] = macText;
        context.app.portal->appendVisitorStatus(resp);
        String json; serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

#endif  // NRSUITE_ENABLE_PORTAL
