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
        esp_err_t err;
        if (mode == WifiBandMode::AUTO) {
            err = esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
        } else if (mode == WifiBandMode::BAND_5G) {
            err = esp_wifi_set_band_mode(WIFI_BAND_MODE_5G_ONLY);
        } else {
            err = esp_wifi_set_band_mode(WIFI_BAND_MODE_2G_ONLY);
        }
        if (err != ESP_OK) {
            error = "band mode setup failed: ";
            error += esp_err_to_name(err);
            return false;
        }
        delay(80);
    }
#else
    (void)applyHardwareMode;
#endif
    return true;
}

}  // namespace wifi_band
