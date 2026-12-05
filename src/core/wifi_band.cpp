#include "core/wifi_band.h"

#include <esp_wifi.h>

#include "core/wifi_band_policy.h"

namespace wifi_band {

bool configure(const char* band, WifiBandMode& mode, String& error,
               bool applyHardwareMode) {
    const Selection selection =
        selectBand(band, wifi_channels::is5GhzEnabled());
    if (!selection.ok) {
        error = selection.error ? selection.error : "unsupported band";
        return false;
    }
    mode = selection.mode;

#if defined(CONFIG_IDF_TARGET_ESP32C5)
    if (applyHardwareMode) {
        // Keep the radio in AUTO mode and let channel selection choose the
        // band. This is the IDF-recommended sequence for C5 and avoids
        // breaking an already-started APSTA interface when moving between
        // 2.4 GHz and 5 GHz operations.
        esp_err_t err = esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
        if (err != ESP_OK && err != ESP_ERR_WIFI_STATE) {
            error = "band mode setup failed: ";
            error += esp_err_to_name(err);
            return false;
        }
        delay(40);
    }
#else
    (void)applyHardwareMode;
#endif
    return true;
}

bool prepareForChannel(uint8_t channel, String& error) {
    if (!wifi_channels::isValidChannel(channel)) {
        error = "invalid channel";
        return false;
    }
#if defined(CONFIG_IDF_TARGET_ESP32C5)
    wifi_band_mode_t current = WIFI_BAND_MODE_AUTO;
    const esp_err_t getErr = esp_wifi_get_band_mode(&current);
    if (getErr != ESP_OK) {
        error = "band mode query failed: ";
        error += esp_err_to_name(getErr);
        return false;
    }
    if (current != WIFI_BAND_MODE_AUTO) {
        const esp_err_t err = esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
        if (err != ESP_OK && err != ESP_ERR_WIFI_STATE) {
            error = "band mode setup failed: ";
            error += esp_err_to_name(err);
            return false;
        }
        delay(80);
    }
#endif
    return true;
}

}  // namespace wifi_band
