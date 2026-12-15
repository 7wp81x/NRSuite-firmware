#include "platform/DeviceInfo.h"

#include <Preferences.h>
#include <cmath>
#include <cstdio>
#include <esp_system.h>

#if defined(CONFIG_IDF_TARGET_ESP32)
extern "C" uint8_t temprature_sens_read();
#elif defined(SOC_TEMP_SENSOR_SUPPORTED)
#include "driver/temperature_sensor.h"
#endif

namespace platform {
namespace {

#if defined(CONFIG_IDF_TARGET_ESP32C3)
constexpr const char* kChipName = "ESP32-C3";
#elif defined(CONFIG_IDF_TARGET_ESP32C5)
constexpr const char* kChipName = "ESP32-C5";
#elif defined(CONFIG_IDF_TARGET_ESP32S3)
constexpr const char* kChipName = "ESP32-S3";
#elif defined(CONFIG_IDF_TARGET_ESP32S2)
constexpr const char* kChipName = "ESP32-S2";
#else
constexpr const char* kChipName = "ESP32";
#endif

}  // namespace

const char* firmwareVersion() {
    return "1.1.0-beta.1";
}

const char* chipName() {
    return kChipName;
}

String deviceId() {
    static String cached;
    if (!cached.isEmpty()) return cached;

    Preferences prefs;
    if (prefs.begin("nrsuite", false)) {
        cached = prefs.getString("device_id", "");
        if (cached.isEmpty()) {
            char buf[16];
            snprintf(buf, sizeof(buf), "NR%08X", (unsigned)esp_random());
            cached = buf;
            prefs.putString("device_id", cached);
        }
        prefs.end();
    }

    if (cached.isEmpty()) cached = "NR00000000";
    return cached;
}

#if defined(CONFIG_IDF_TARGET_ESP32)
bool readChipTemperatureC(float& outCelsius) {
    // Classic ESP32 has an internal sensor but the current Arduino/IDF target
    // does not link the official temperature-sensor driver. This ROM-backed
    // value is best-effort only.
    const float celsius = (temprature_sens_read() - 32.0f) / 1.8f;
    if (!std::isfinite(celsius) || celsius < -40.0f || celsius > 125.0f) {
        return false;
    }
    outCelsius = celsius;
    return true;
}
#elif defined(SOC_TEMP_SENSOR_SUPPORTED)
namespace {
temperature_sensor_handle_t gTempSensor = nullptr;
bool gTempSensorInitAttempted = false;
}

bool readChipTemperatureC(float& outCelsius) {
    if (!gTempSensorInitAttempted) {
        gTempSensorInitAttempted = true;
        temperature_sensor_config_t config =
            TEMPERATURE_SENSOR_CONFIG_DEFAULT(-10, 80);
        esp_err_t err = temperature_sensor_install(&config, &gTempSensor);
        if (err != ESP_OK) {
            // Fall back to the range used by Arduino's temperatureRead().
            config = TEMPERATURE_SENSOR_CONFIG_DEFAULT(10, 50);
            err = temperature_sensor_install(&config, &gTempSensor);
        }
        if (err == ESP_OK && temperature_sensor_enable(gTempSensor) != ESP_OK) {
            temperature_sensor_uninstall(gTempSensor);
            gTempSensor = nullptr;
        }
    }
    if (gTempSensor == nullptr) return false;

    float celsius = NAN;
    if (temperature_sensor_get_celsius(gTempSensor, &celsius) != ESP_OK) {
        return false;
    }
    if (!std::isfinite(celsius) || celsius < -40.0f || celsius > 125.0f) {
        return false;
    }
    outCelsius = celsius;
    return true;
}
#else
bool readChipTemperatureC(float&) {
    return false;
}
#endif

}  // namespace platform
