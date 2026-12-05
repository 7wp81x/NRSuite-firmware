#include "remote_scan.h"

#include "modules/wifi_scan/WifiScanService.h"
#include "scan_results.h"

extern BridgeProtocol proto;
extern ScanResultStore scanResults;

bool runRemoteWifiScan(WifiBandMode bandMode, uint32_t settleMs, uint16_t dwellMs,
                       uint32_t& scanId, size_t& resultCount, String& error) {
    return wifiScanService.runRemote(proto, scanResults, bandMode, settleMs,
                                     dwellMs, scanId, resultCount, error);
}

uint32_t remoteWifiScanId() {
    return wifiScanService.remoteScanId();
}

size_t remoteWifiScanCount() {
    return wifiScanService.remoteScanCount();
}

size_t appendRemoteWifiScanResults(JsonArray& out, size_t offset, size_t limit,
                                   size_t& nextOffset) {
    return wifiScanService.appendRemoteResults(scanResults, out, offset, limit,
                                               nextOffset);
}
