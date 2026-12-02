#include "wifi_scan_utils.h"

#include <WiFi.h>
#include <esp_wifi.h>

bool wifiScanPreflight(bool preserveAp, String& error) {
    wifi_mode_t mode = WiFi.getMode();
    const bool hasStation = mode == WIFI_MODE_STA || mode == WIFI_MODE_APSTA;
    const bool needsAp = preserveAp && mode != WIFI_MODE_APSTA;

    if (!hasStation || needsAp) {
        const wifi_mode_t target = preserveAp ? WIFI_MODE_APSTA : WIFI_MODE_STA;
        if (!WiFi.mode(target)) {
            error = "wifi_mode_set_failed";
            return false;
        }
        delay(300);
        mode = WiFi.getMode();
    }

    if (mode != WIFI_MODE_STA && mode != WIFI_MODE_APSTA) {
        error = "wifi_scan_mode_unavailable";
        return false;
    }

    const esp_err_t startResult = esp_wifi_start();
    if (startResult != ESP_OK && startResult != ESP_ERR_WIFI_STATE) {
        error = String("wifi_start_failed:") + esp_err_to_name(startResult);
        return false;
    }

    // Clear a stale scan state before the caller starts a fresh scan.
    esp_wifi_scan_stop();
    delay(180);
    return true;
}
