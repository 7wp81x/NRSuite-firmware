// remote_scan.h
#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "core/wifi_channels.h"

/**
 * Dedicated remote WiFi scan entry point.
 *
 * Unlike the USB SCAN_WIFI command, this path intentionally does not call
 * radioIdle(). It scans while the Remote Mode AP is active and stores a bounded
 * result snapshot for authenticated HTTP polling.
 */
bool runRemoteWifiScan(WifiBandMode bandMode, uint32_t settleMs, uint16_t dwellMs,
                       uint32_t& scanId, size_t& resultCount, String& error);
uint32_t remoteWifiScanId();
size_t remoteWifiScanCount();
size_t appendRemoteWifiScanResults(JsonArray& out, size_t offset, size_t limit,
                                   size_t& nextOffset);
