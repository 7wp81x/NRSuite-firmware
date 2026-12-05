#include "modules/wifi_scan/WifiScanService.h"

#include <WiFi.h>
#include <esp_wifi.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "NrDebugLog.h"
#include "core/regulatory.h"
#include "wifi_scan_utils.h"

WifiScanService wifiScanService;

namespace {
constexpr uint32_t kLowResultWindowMs = 60000;
constexpr uint8_t kMaxAttempts = 3;

const char* authModeStr(wifi_auth_mode_t mode) {
    switch (mode) {
        case WIFI_AUTH_OPEN: return "OPEN";
        case WIFI_AUTH_WEP: return "WEP";
        case WIFI_AUTH_WPA_PSK: return "WPA-PSK";
        case WIFI_AUTH_WPA2_PSK: return "WPA2-PSK";
        case WIFI_AUTH_WPA_WPA2_PSK: return "WPA/WPA2-PSK";
        case WIFI_AUTH_WPA2_ENTERPRISE: return "WPA2-ENTERPRISE";
        case WIFI_AUTH_WPA3_PSK: return "WPA3-PSK";
        case WIFI_AUTH_WPA2_WPA3_PSK: return "WPA2/WPA3-PSK";
        case WIFI_AUTH_WAPI_PSK: return "WAPI-PSK";
        default: return "UNKNOWN";
    }
}
}  // namespace

bool WifiScanService::resultLooksLow(uint16_t count) const {
    if (count == 0) return true;
    if (lastGoodCount_ < 3) return false;
    if (millis() - lastGoodMs_ > kLowResultWindowMs) return false;
    uint16_t lowThreshold = lastGoodCount_ / 2;
    if (lowThreshold < 2) lowThreshold = 2;
    return count < lowThreshold;
}

void WifiScanService::emitDiag(BridgeProtocol& proto, const char* stage,
                               const char* error, int count,
                               WifiBandMode bandMode) {
    JsonDocument event;
    event["stage"] = stage;
    event["error"] = error ? error : "";
    event["count"] = count;
    event["band"] = wifi_channels::bandModeName(bandMode);
    event["wifi_mode"] = static_cast<int>(WiFi.getMode());
    event["channel"] = WiFi.channel();
    event["heap"] = ESP.getFreeHeap();
    proto.sendEvent("network_diag", event);
}

void WifiScanService::finish(bool stopScan) {
    if (stopScan) esp_wifi_scan_stop();
    inProgress_ = false;
    lastScanEndMs_ = millis();
}

int WifiScanService::idfScan(BridgeProtocol& proto, WifiBandMode bandMode,
                             uint32_t settleMs, uint16_t dwellMs,
                             bool preserveAp) {
    if (inProgress_) {
        NRSUITE_DEBUG_PRINTLN(
            "SCAN_WIFI: rejected because another scan is already in progress");
        return -2;
    }
    inProgress_ = true;

#if defined(CONFIG_IDF_TARGET_ESP32C5)
    // Keep the radio in AUTO band mode so the idle 2.4 GHz helper SoftAP does
    // not prevent the STA interface from scanning 5 GHz.
    const esp_err_t bandErr = esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
    if (bandErr != ESP_OK) {
        NRSUITE_DEBUG_PRINTF(
            "SCAN_WIFI: failed to enable dual-band mode: %s (%d)\n",
            esp_err_to_name(bandErr), (int)bandErr);
        finish(false);
        return -1;
    }
    delay(80);
#endif

    String preflightError;
    if (!wifiScanPreflight(preserveAp, preflightError)) {
        emitDiag(proto, "scan_preflight_failed", preflightError.c_str(), -1,
                 bandMode);
        finish(false);
        return -1;
    }

    settleMs = constrain(settleMs, kMinSettleMs, kMaxSettleMs);
    const uint32_t sinceLastScanMs = millis() - lastScanEndMs_;
    if (sinceLastScanMs < settleMs) {
        const uint32_t waitMs = settleMs - sinceLastScanMs;
        NRSUITE_DEBUG_PRINTF("SCAN_WIFI: settling for %lu ms before scan\n",
                             (unsigned long)waitMs);
        delay(waitMs);
    }

    uint16_t bitmap2g = 0;
    uint32_t bitmap5g = 0;
    if (bandMode != WifiBandMode::BAND_5G) {
        for (uint8_t channel = 1; channel <= 14; ++channel) {
            if (regulatory::isChannelAllowedByCountry(channel)) {
                bitmap2g |= static_cast<uint16_t>(1u << channel);
            }
        }
    }
    if (wifi_channels::is5GhzEnabled() && bandMode != WifiBandMode::BAND_2G) {
        for (uint8_t channel : wifi_channels::k5GChannels) {
            if (!regulatory::isChannelAllowedByCountry(channel)) continue;
            const int bit = wifi_channels::channel5gBit(channel);
            if (bit > 0) bitmap5g |= (1u << bit);
        }
    }

    wifi_scan_config_t cfg = {};
    cfg.ssid = nullptr;
    cfg.bssid = nullptr;
    cfg.channel = 0;
    cfg.show_hidden = true;
    cfg.scan_type = bandMode == WifiBandMode::BAND_5G
                        ? WIFI_SCAN_TYPE_PASSIVE
                        : WIFI_SCAN_TYPE_ACTIVE;
    uint16_t activeMinMs = static_cast<uint16_t>(dwellMs / 2);
    if (activeMinMs < 100) activeMinMs = 100;
    cfg.scan_time.active.min = activeMinMs;
    cfg.scan_time.active.max = dwellMs;
    cfg.scan_time.passive = dwellMs;
    cfg.channel_bitmap.ghz_2_channels = bitmap2g;
    cfg.channel_bitmap.ghz_5_channels = bitmap5g;

    wifi_scan_config_t fallbackCfg = cfg;
    fallbackCfg.channel_bitmap.ghz_2_channels = 0;
    fallbackCfg.channel_bitmap.ghz_5_channels = 0;
    bool usingFallbackCfg = false;

    NRSUITE_DEBUG_PRINTF(
        "SCAN_WIFI: band=%s bitmap2g=0x%04X bitmap5g=0x%08X type=%s "
        "settle_ms=%lu dwell_ms=%u active=%u-%u passive=%u\n",
        wifi_channels::bandModeName(bandMode), bitmap2g, bitmap5g,
        cfg.scan_type == WIFI_SCAN_TYPE_PASSIVE ? "passive" : "active",
        (unsigned long)settleMs, (unsigned)dwellMs,
        (unsigned)cfg.scan_time.active.min,
        (unsigned)cfg.scan_time.active.max, (unsigned)cfg.scan_time.passive);

    for (uint8_t attempt = 1; attempt <= kMaxAttempts; ++attempt) {
        esp_wifi_scan_stop();
        delay(50);

        const uint32_t startedAt = millis();
        NRSUITE_DEBUG_PRINTF("SCAN_WIFI: esp_wifi_scan_start attempt %u/%u\n",
                             (unsigned)attempt, (unsigned)kMaxAttempts);
        wifi_scan_config_t* activeCfg = usingFallbackCfg ? &fallbackCfg : &cfg;
        esp_err_t err = esp_wifi_scan_start(activeCfg, true);
        if (err != ESP_OK && !usingFallbackCfg) {
            NRSUITE_DEBUG_PRINTF(
                "SCAN_WIFI: bitmap scan failed: %s (%d); retrying without channel bitmap\n",
                esp_err_to_name(err), (int)err);
            emitDiag(proto, "scan_retry_plain", esp_err_to_name(err), -1,
                     bandMode);
            usingFallbackCfg = true;
            esp_wifi_scan_stop();
            delay(250);
            activeCfg = &fallbackCfg;
            err = esp_wifi_scan_start(activeCfg, true);
        }
        if (err != ESP_OK) {
            NRSUITE_DEBUG_PRINTF(
                "SCAN_WIFI: esp_wifi_scan_start attempt %u failed: %s (%d)\n",
                (unsigned)attempt, esp_err_to_name(err), (int)err);
            if (attempt < kMaxAttempts) {
                String retryError;
                wifiScanPreflight(preserveAp, retryError);
                esp_wifi_scan_stop();
                delay(settleMs);
                continue;
            }
            emitDiag(proto, "scan_start_failed", esp_err_to_name(err), -1,
                     bandMode);
            finish(false);
            return -1;
        }

        uint16_t count = 0;
        err = esp_wifi_scan_get_ap_num(&count);
        if (err != ESP_OK) {
            NRSUITE_DEBUG_PRINTF(
                "SCAN_WIFI: esp_wifi_scan_get_ap_num attempt %u failed: %s (%d)\n",
                (unsigned)attempt, esp_err_to_name(err), (int)err);
            if (attempt < kMaxAttempts) {
                esp_wifi_scan_stop();
                delay(settleMs);
                continue;
            }
            finish(false);
            return -1;
        }

        const bool lowResult = resultLooksLow(count);
        NRSUITE_DEBUG_PRINTF(
            "SCAN_WIFI: attempt %u complete in %lu ms, raw_count=%u "
            "last_good=%u low_result=%s\n",
            (unsigned)attempt, (unsigned long)(millis() - startedAt),
            (unsigned)count, (unsigned)lastGoodCount_,
            lowResult ? "yes" : "no");

        if (lowResult && attempt < kMaxAttempts) {
            NRSUITE_DEBUG_PRINTLN(
                "SCAN_WIFI: empty/low result; retrying after settle");
            esp_wifi_scan_stop();
            delay(settleMs);
            continue;
        }
        if (count > 0) {
            lastGoodCount_ = count;
            lastGoodMs_ = millis();
        }
        emitDiag(proto, "scan_complete", nullptr, (int)count, bandMode);
        return (int)count;
    }

    finish(false);
    return -1;
}

WifiScanService::ScanOutcome WifiScanService::scan(
    BridgeProtocol& proto, ScanResultStore& store,
    const ScanOptions& options) {
    ScanOutcome outcome;
    const int rawCount = idfScan(proto, options.bandMode, options.settleMs,
                                 options.dwellMs, false);
    if (rawCount == -2) {
        outcome.alreadyRunning = true;
        return outcome;
    }
    if (rawCount < 0) return outcome;

    outcome.ok = true;
    outcome.rawCount = rawCount;
    if (options.pullResults) {
        outcome.scanId = nextScanId();
        store.begin(ScanResultStore::Kind::Wifi, outcome.scanId);
    }

    int emittedCount = 0;
    int storedCount = 0;
    if (rawCount > 0) {
        uint16_t count = static_cast<uint16_t>(rawCount);
        wifi_ap_record_t* records = static_cast<wifi_ap_record_t*>(
            malloc(count * sizeof(wifi_ap_record_t)));
        const esp_err_t recordsErr = records
            ? esp_wifi_scan_get_ap_records(&count, records)
            : ESP_ERR_NO_MEM;
        if (recordsErr == ESP_OK) {
            for (int i = 0; i < count; ++i) {
                if (options.bandMode == WifiBandMode::BAND_2G &&
                    records[i].primary >= 36) {
                    continue;
                }
                if (options.bandMode == WifiBandMode::BAND_5G &&
                    records[i].primary < 36) {
                    continue;
                }

                char bssid[18];
                snprintf(bssid, sizeof(bssid),
                         "%02X:%02X:%02X:%02X:%02X:%02X",
                         records[i].bssid[0], records[i].bssid[1],
                         records[i].bssid[2], records[i].bssid[3],
                         records[i].bssid[4], records[i].bssid[5]);

                if (options.pullResults) {
                    ScanResultStore::Record result;
                    memcpy(result.ssid, records[i].ssid, sizeof(result.ssid));
                    result.ssid[sizeof(result.ssid) - 1] = '\0';
                    memcpy(result.bssid, records[i].bssid,
                           sizeof(result.bssid));
                    result.channel = records[i].primary;
                    result.rssi = records[i].rssi;
                    strncpy(result.security, authModeStr(records[i].authmode),
                            sizeof(result.security) - 1);
                    result.security[sizeof(result.security) - 1] = '\0';
                    result.wps = static_cast<bool>(records[i].wps);
                    result.band = records[i].primary >= 36 ? 1 : 0;
                    if (store.add(result)) ++storedCount;
                } else {
                    JsonDocument ev;
                    ev["ssid"] = reinterpret_cast<char*>(records[i].ssid);
                    ev["bssid"] = bssid;
                    ev["channel"] = records[i].primary;
                    ev["rssi"] = records[i].rssi;
                    ev["security"] = authModeStr(records[i].authmode);
                    ev["wps"] = static_cast<bool>(records[i].wps);
                    ev["band"] = wifi_channels::bandForChannel(records[i].primary);
                    proto.sendEvent("scan_ap", ev);
                    proto.flushActive();
                    delay(2);
                    ++emittedCount;
                }
            }
        } else {
            NRSUITE_DEBUG_PRINTF(
                "SCAN_WIFI: esp_wifi_scan_get_ap_records failed: %s (%d), records=%s\n",
                esp_err_to_name(recordsErr), (int)recordsErr,
                records ? "allocated" : "malloc-failed");
        }
        free(records);
    }

    finish(true);
    outcome.reportedCount = options.pullResults ? storedCount : emittedCount;
    outcome.truncated = rawCount > outcome.reportedCount;
    NRSUITE_DEBUG_PRINTF(
        "SCAN_WIFI: response raw_count=%d reported_count=%d pull=%s band=%s\n",
        rawCount, outcome.reportedCount, options.pullResults ? "yes" : "no",
        wifi_channels::bandModeName(options.bandMode));
    return outcome;
}

bool WifiScanService::runRemote(BridgeProtocol& proto, ScanResultStore& store,
                                WifiBandMode bandMode,
                                uint32_t settleMs, uint16_t dwellMs,
                                uint32_t& scanId, size_t& resultCount,
                                String& error) {
    if (inProgress_) {
        error = "scan_in_progress";
        return false;
    }

    settleMs = constrain(settleMs, kMinSettleMs, kMaxSettleMs);
    dwellMs = constrain(dwellMs, kMinDwellMs, kMaxDwellMs);
    const int n = idfScan(proto, bandMode, settleMs, dwellMs, true);
    if (n == -2) {
        error = "scan_in_progress";
        return false;
    }
    if (n < 0) {
        error = "scan_failed";
        return false;
    }

    scanId = nextScanId();
    store.begin(ScanResultStore::Kind::Wifi, scanId);
    size_t stored = 0;
    if (n > 0) {
        uint16_t count = static_cast<uint16_t>(n);
        wifi_ap_record_t* records = static_cast<wifi_ap_record_t*>(
            malloc(count * sizeof(wifi_ap_record_t)));
        if (records) {
            const esp_err_t recordsErr = esp_wifi_scan_get_ap_records(&count, records);
            if (recordsErr == ESP_OK) {
                for (int i = 0; i < count; ++i) {
                    if (bandMode == WifiBandMode::BAND_2G && records[i].primary >= 36) {
                        continue;
                    }
                    if (bandMode == WifiBandMode::BAND_5G && records[i].primary < 36) {
                        continue;
                    }
                    ScanResultStore::Record result;
                    memcpy(result.ssid, records[i].ssid, sizeof(result.ssid));
                    result.ssid[sizeof(result.ssid) - 1] = '\0';
                    memcpy(result.bssid, records[i].bssid,
                           sizeof(result.bssid));
                    result.channel = records[i].primary;
                    result.rssi = records[i].rssi;
                    strncpy(result.security, authModeStr(records[i].authmode),
                            sizeof(result.security) - 1);
                    result.band = records[i].primary >= 36 ? 1 : 0;
                    result.lastSeenMs = millis();
                    if (store.add(result)) ++stored;
                }
            }
            free(records);
        }
    }
    finish(true);
    remoteScanId_ = scanId;
    remoteScanCount_ = stored;
    resultCount = stored;
    return true;
}

size_t WifiScanService::appendRemoteResults(ScanResultStore& store,
                                            JsonArray& out, size_t offset,
                                            size_t limit,
                                            size_t& nextOffset) const {
    if (remoteScanId_ == 0 || !store.matches(remoteScanId_)) {
        nextOffset = offset;
        return 0;
    }
    return store.appendResults(out, offset, limit, nextOffset);
}
