#include "core/regulatory.h"

#include <Preferences.h>
#include <esp_wifi.h>

#include "NrDebugLog.h"
#include "core/wifi_channels.h"

namespace {
String channelError(uint8_t channel) {
    char countryCode[4] = {0};
    esp_wifi_get_country_code(countryCode);
    String error = "channel ";
    error += channel;
    error += " is not allowed by regulatory country ";
    error += (countryCode[0] ? countryCode : "CH");
    return error;
}
}  // namespace

namespace regulatory {

bool isChannelAllowedByCountry(uint8_t channel) {
    wifi_country_t country = {};
    if (esp_wifi_get_country(&country) != ESP_OK) return true;

    if (channel >= 1 && channel <= 14) {
        if (country.nchan == 0) return true;
        return channel >= country.schan &&
               channel < static_cast<uint16_t>(country.schan) +
                             static_cast<uint16_t>(country.nchan);
    }

#if CONFIG_SOC_WIFI_SUPPORT_5G
    if (!wifi_channels::is5GhzEnabled()) return false;
    const int bit = wifi_channels::channel5gBit(channel);
    if (bit < 0) return false;
    if (country.wifi_5g_channel_mask == 0) return true;
    return (country.wifi_5g_channel_mask & (1u << bit)) != 0;
#else
    return false;
#endif
}

bool validateChannel(uint8_t channel, String& error) {
    if (isChannelAllowedByCountry(channel)) return true;
    error = channelError(channel);
    return false;
}

void appendAllowedWifiChannels(JsonDocument& doc) {
    JsonArray channels2g = doc["allowed_2ghz_channels"].to<JsonArray>();
    for (uint8_t channel = 1; channel <= 14; ++channel) {
        if (isChannelAllowedByCountry(channel)) channels2g.add(channel);
    }

    JsonArray channels5g = doc["allowed_5ghz_channels"].to<JsonArray>();
    if (wifi_channels::is5GhzEnabled()) {
        for (uint8_t channel : wifi_channels::k5GChannels) {
            if (isChannelAllowedByCountry(channel)) channels5g.add(channel);
        }
    }
}

void applyStoredWifiCountry() {
    Preferences prefs;
    String country = "CH";
    if (prefs.begin("nrsuite", true)) {
        country = prefs.getString("wifi_country", "CH");
        prefs.end();
    }
    country.trim();
    country.toUpperCase();
    if (country.length() != 2) country = "CH";
    const esp_err_t err = esp_wifi_set_country_code(country.c_str(), false);
    if (err != ESP_OK) {
        NRSUITE_DEBUG_PRINTF("WiFi country %s rejected: %s (%d)\n",
                             country.c_str(), esp_err_to_name(err), (int)err);
        esp_wifi_set_country_code("CH", false);
    }
}

}  // namespace regulatory
