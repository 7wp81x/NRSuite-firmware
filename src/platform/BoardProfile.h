#pragma once

#include <soc/soc_caps.h>

/**
 * Compile-time board capabilities.
 *
 * Keep all board-specific feature decisions here instead of scattering
 * CONFIG_IDF_TARGET_* checks through commands and modules. This file is a
 * foundation for the incremental refactor; existing build flags remain the
 * source of truth until each subsystem is migrated.
 */
struct BoardProfile {
    const char* chipName;
    bool nativeUsb;
    bool ble;
    bool portal;
    bool networkMode;
    bool remoteCapture;
    bool msc;
    bool hid;
    bool psram;
};

constexpr BoardProfile currentBoardProfile() {
#if defined(CONFIG_IDF_TARGET_ESP32S3)
    return BoardProfile{
        "ESP32-S3",
        true,
#if defined(ENABLE_BLE_HID)
        true,
#else
        false,
#endif
        true,
        true,
        true,
        true,
        true,
        true,
    };
#elif defined(CONFIG_IDF_TARGET_ESP32S2)
    return BoardProfile{
        "ESP32-S2", true, false, false, false, false, true, true, false,
    };
#elif defined(CONFIG_IDF_TARGET_ESP32C3)
    return BoardProfile{
        "ESP32-C3",
        true,
#if defined(ENABLE_BLE_HID)
        true,
#else
        false,
#endif
        true,
        true,
        true,
        false,
        false,
        false,
    };
#elif defined(CONFIG_IDF_TARGET_ESP32C5)
    return BoardProfile{
        "ESP32-C5",
        true,
#if defined(ENABLE_BLE_HID)
        true,
#else
        false,
#endif
        true,
        true,
        true,
        false,
        false,
        false,
    };
#else
    return BoardProfile{
        "ESP32", false, false, true, true, true, false, false, false,
    };
#endif
}
