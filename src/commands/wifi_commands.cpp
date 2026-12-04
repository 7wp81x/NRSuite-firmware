#include "commands/wifi_commands.h"

#include <esp_wifi.h>

#include "core/wifi_band.h"
#include "core/wifi_channels.h"
#include "core/regulatory.h"
#include "modules/wifi_scan/WifiScanService.h"
#include "protocol/Response.h"
#include "scan_results.h"
#include "sniffer.h"

bool handleWifiScanCommand(uint8_t id, JsonDocument& doc,
                           CommandContext& context) {
    const bool wasSniffing = context.sniffer.active();
    const uint8_t previousChannel = context.sniffer.channel();
    const bool wasHopping = context.sniffer.hopping();

    context.radioIdle();

    const char* band = doc["args"]["band"] | "auto";
    WifiBandMode bandMode = WifiBandMode::BAND_2G;
    String bandError;
    if (!wifi_band::configure(band, bandMode, bandError, false)) {
        context.proto.sendResp(id, false, bandError.c_str());
        return true;
    }

    WifiScanService::ScanOptions options;
    options.bandMode = bandMode;
    options.settleMs = constrain(
        doc["args"]["settle_ms"] | WifiScanService::kDefaultSettleMs,
        WifiScanService::kMinSettleMs,
        WifiScanService::kMaxSettleMs);
    options.dwellMs = constrain(
        doc["args"]["dwell_ms"] | WifiScanService::kDefaultDwellMs,
        WifiScanService::kMinDwellMs,
        WifiScanService::kMaxDwellMs);
    options.pullResults = doc["args"]["pull_results"] | false;

    const WifiScanService::ScanOutcome outcome =
        context.wifiScan.scan(context.proto, context.scanResults, options);
    if (outcome.alreadyRunning) {
        context.proto.sendResp(id, false, "scan already in progress");
        return true;
    }
    if (!outcome.ok) {
        context.proto.sendResp(id, false, "scan failed");
        return true;
    }

    JsonDocument resp;
    resp["ok"] = true;
    resp["count"] = outcome.reportedCount;
    resp["scanned"] = outcome.rawCount;
    resp["band"] = wifi_channels::bandModeName(bandMode);
    resp["dwell_ms"] = options.dwellMs;
    if (options.pullResults) {
        resp["scan_id"] = outcome.scanId;
        resp["kind"] = "wifi";
        resp["truncated"] = outcome.truncated;
    }
    String json;
    serializeJson(resp, json);
    context.proto.sendRaw(TYPE_RESP, id,
                          reinterpret_cast<const uint8_t*>(json.c_str()),
                          json.length());

    if (wasSniffing) {
        if (wasHopping) context.sniffer.startHop(300);
        else context.sniffer.startFixed(previousChannel,
                                        wifi_channels::is5GhzEnabled());
    }
    return true;
}

bool handleScanResultsCommand(uint8_t id, JsonDocument& doc,
                              CommandContext& context) {
    const uint32_t scanId = doc["args"]["scan_id"] | 0;
    const size_t offset = doc["args"]["offset"] | 0;
    uint16_t limit = doc["args"]["limit"] | ScanResultStore::kDefaultChunkLimit;
    if (limit == 0) limit = ScanResultStore::kDefaultChunkLimit;
    if (limit > ScanResultStore::kMaxChunkLimit) {
        limit = ScanResultStore::kMaxChunkLimit;
    }

    if (scanId == 0 || !context.scanResults.matches(scanId)) {
        context.proto.sendResp(id, false, "scan result snapshot not found");
        return true;
    }
    if (offset > context.scanResults.count()) {
        context.proto.sendResp(id, false, "scan result offset out of range");
        return true;
    }

    JsonDocument resp;
    resp["ok"] = true;
    resp["scan_id"] = scanId;
    resp["kind"] = context.scanResults.kindName();
    resp["offset"] = (uint32_t)offset;
    resp["limit"] = limit;
    resp["total"] = (uint32_t)context.scanResults.count();
    resp["crc32"] = context.scanResults.crc32ForRange(offset, limit);
    JsonArray results = resp["results"].to<JsonArray>();
    size_t nextOffset = offset;
    const size_t chunkCount = context.scanResults.appendResults(
        results, offset, limit, nextOffset);
    resp["count"] = (uint32_t)chunkCount;
    resp["next_offset"] = (uint32_t)nextOffset;
    String json;
    serializeJson(resp, json);
    context.proto.sendRaw(TYPE_RESP, id,
                          reinterpret_cast<const uint8_t*>(json.c_str()),
                          json.length());
    return true;
}

bool handleSetChannelCommand(uint8_t id, JsonDocument& doc,
                             CommandContext& context) {
    const uint8_t channel = doc["args"]["channel"] | 1;
    if (!wifi_channels::isValidChannel(channel)) {
        context.proto.sendResp(id, false, "invalid channel");
        return true;
    }
    String regulatoryError;
    if (!regulatory::validateChannel(channel, regulatoryError)) {
        context.proto.sendResp(id, false, regulatoryError.c_str());
        return true;
    }
    const bool ok = context.sniffer.setChannel(channel);
    if (ok) protocol_response::sendOk(context.proto, id, "channel set");
    else protocol_response::sendError(context.proto, id, "channel change failed");
    return true;
}
