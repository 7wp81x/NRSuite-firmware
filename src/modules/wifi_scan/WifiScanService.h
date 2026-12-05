#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>

#include "BridgeProtocol.h"
#include "core/wifi_channels.h"
#include "scan_results.h"

/**
 * WiFi scan state machine.
 *
 * Owns retry/settle state and emits scan events. Command handlers remain
 * responsible for request validation, radio-idle policy, and response JSON.
 */
class WifiScanService {
public:
    static constexpr uint32_t kDefaultSettleMs = 900;
    static constexpr uint32_t kMinSettleMs = 250;
    static constexpr uint32_t kMaxSettleMs = 5000;
    static constexpr uint16_t kMinDwellMs = 200;
    static constexpr uint16_t kMaxDwellMs = 1000;
#if defined(CONFIG_IDF_TARGET_ESP32)
    static constexpr uint16_t kDefaultDwellMs = 500;
#else
    static constexpr uint16_t kDefaultDwellMs = 300;
#endif

    struct ScanOptions {
        WifiBandMode bandMode = WifiBandMode::BAND_2G;
        uint32_t settleMs = kDefaultSettleMs;
        uint16_t dwellMs = kDefaultDwellMs;
        bool pullResults = false;
    };

    struct ScanOutcome {
        bool ok = false;
        bool alreadyRunning = false;
        int rawCount = 0;
        int reportedCount = 0;
        uint32_t scanId = 0;
        bool truncated = false;
    };

    uint32_t nextScanId() { return nextScanId_++; }

    ScanOutcome scan(BridgeProtocol& proto, ScanResultStore& store,
                     const ScanOptions& options);

    bool runRemote(BridgeProtocol& proto, ScanResultStore& store,
                   WifiBandMode bandMode,
                   uint32_t settleMs, uint16_t dwellMs,
                   uint32_t& scanId, size_t& resultCount, String& error);

    uint32_t remoteScanId() const { return remoteScanId_; }
    size_t remoteScanCount() const { return remoteScanCount_; }

    size_t appendRemoteResults(ScanResultStore& store, JsonArray& out,
                               size_t offset, size_t limit,
                               size_t& nextOffset) const;

private:
    int idfScan(BridgeProtocol& proto, WifiBandMode bandMode,
                uint32_t settleMs, uint16_t dwellMs, bool preserveAp);
    bool resultLooksLow(uint16_t count) const;
    void emitDiag(BridgeProtocol& proto, const char* stage, const char* error,
                  int count, WifiBandMode bandMode);
    void finish(bool stopScan);

    bool inProgress_ = false;
    uint32_t lastScanEndMs_ = 0;
    uint16_t lastGoodCount_ = 0;
    uint32_t lastGoodMs_ = 0;
    uint32_t nextScanId_ = 1;
    uint32_t remoteScanId_ = 0;
    size_t remoteScanCount_ = 0;
};

extern WifiScanService wifiScanService;
