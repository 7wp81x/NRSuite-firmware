#include "core/RadioCoordinator.h"

#include <Arduino.h>
#include <esp_wifi.h>

#include "FileUpload.h"
#include "UsbHID.h"
#include "app/AppContext.h"
#include "beacon.h"
#include "ble_hid.h"
#include "ble_pin_bruteforce.h"
#include "ble_profile.h"
#include "ble_scanner.h"
#include "deauth_detector.h"
#include "hidden_ap.h"
#include "ir_remote.h"
#include "ld2450.h"
#include "mass_storage.h"
#include "mesh.h"
#include "network_mode.h"
#include "pin_bruteforce.h"
#include "pn532_nfc.h"
#include "portal.h"
#include "sniffer.h"
#include "wps_attempt_detector.h"
#include "wps_pixie.h"

RadioCoordinator radioCoordinator;

void RadioCoordinator::stopRadioModules(AppContext& app) {
    if (deauthStop_) deauthStop_();
    app.mesh.stop();
    app.sniffer.stop();
    app.deauthDetector.stop();
    app.hiddenApDetector.stop();
    app.beacon.stop();
#if NRSUITE_ENABLE_PORTAL
    if (app.portal) app.portal->stop();
#endif
#if NRSUITE_ENABLE_NETWORK_MODE
    if (app.networkMode) app.networkMode->stop(false);
#endif
    app.wpsPixie.stop();
    app.wpsAttemptDetector.stop();
    esp_wifi_set_promiscuous(false);
}

void RadioCoordinator::stopAllModules(AppContext& app) {
    pinBruteforce.stop();
    app.ld2450.stop();
    app.irRemote.stopRx();
    app.irRemote.stopTx();
    app.pn532Nfc.stopScan();
    stopRadioModules(app);
#ifdef ENABLE_BLE_HID
    if (app.bleProfile) app.bleProfile->stop();
    if (app.bleScanner) app.bleScanner->stop();
    BleHid::end();
    blePinBruteforce.onBleEnded();
#endif
#if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
    FileUpload::reset();
#endif
    vTaskDelay(pdMS_TO_TICKS(120));
}

void RadioCoordinator::idle(AppContext& app) {
    stopRadioModules(app);
#ifdef ENABLE_BLE_HID
    if (app.bleProfile) app.bleProfile->stop();
    if (app.bleScanner) app.bleScanner->stop();
#endif
    vTaskDelay(pdMS_TO_TICKS(80));
}
