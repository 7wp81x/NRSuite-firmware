// wifi_scan_utils.h
#pragma once

#include <Arduino.h>

/**
 * Put the Wi-Fi driver into a state where active station scans are accepted.
 *
 * USB scans normally use WIFI_STA. Remote scans pass preserveAp=true so the
 * management AP remains available while the scan is in progress.
 */
bool wifiScanPreflight(bool preserveAp, String& error);
