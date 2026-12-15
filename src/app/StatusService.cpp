#include "app/StatusService.h"

#include <ArduinoJson.h>
#include <esp_wifi.h>
#include <cmath>
#include <cstring>

#include "app/AppContext.h"
#include "beacon.h"
#include "ble_profile.h"
#include "ble_scanner.h"
#include "core/regulatory.h"
#include "deauth_detector.h"
#include "hidden_ap.h"
#include "ir_remote.h"
#include "mesh.h"
#include "network_mode.h"
#include "platform/DeviceInfo.h"
#include "portal.h"
#include "sniffer.h"
#include "wps_pixie.h"

#ifndef NRSUITE_ENABLE_NRUGOCHI
#define NRSUITE_ENABLE_NRUGOCHI 1
#endif

#if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
#define STATUS_MSC_SUPPORTED 1
#define STATUS_HID_SUPPORTED 1
#else
#define STATUS_MSC_SUPPORTED 0
#define STATUS_HID_SUPPORTED 0
#endif

namespace status_service {

void sendStatusResponse(AppContext& app, BridgeProtocol& proto, uint8_t id) {
    JsonDocument resp;
    resp["ok"]       = true;
    resp["uptime"]   = millis();
    resp["heap"]     = ESP.getFreeHeap();
    resp["heap_total"]     = ESP.getHeapSize();
    resp["heap_used"]      = ESP.getHeapSize() - ESP.getFreeHeap();
    resp["heap_min_free"]  = ESP.getMinFreeHeap();
    resp["heap_max_alloc"] = ESP.getMaxAllocHeap();
    resp["psram_total"]    = ESP.getPsramSize();
    resp["psram_free"]     = ESP.getFreePsram();
    resp["chip_cores"]     = ESP.getChipCores();
    resp["cpu_mhz"]        = ESP.getCpuFreqMHz();
    resp["flash_size"]     = ESP.getFlashChipSize();
    resp["sdk"]            = ESP.getSdkVersion();
    float chipTempC = 0.0f;
    if (platform::readChipTemperatureC(chipTempC)) {
        resp["temp_c"] = roundf(chipTempC * 10.0f) / 10.0f;
    }
    resp["transport"] = proto.activeTransportName();
    resp["chip"]      = platform::chipName();
    resp["proto"]       = 1;
    resp["proto_minor"] = 4;
    resp["fw"]          = platform::firmwareVersion();
    resp["device_id"] = platform::deviceId();
    char countryCode[4] = {0};
    if (esp_wifi_get_country_code(countryCode) != ESP_OK) {
        strcpy(countryCode, "CH");
    }
    resp["country"] = countryCode;
    regulatory::appendAllowedWifiChannels(resp);
    JsonArray features = resp["features"].to<JsonArray>();
    features.add("wifi");
    features.add("wifi_2ghz");
#if defined(CONFIG_IDF_TARGET_ESP32C5)
    features.add("wifi_5ghz");
#endif
    if (ESP.getPsramSize() > 0) {
        features.add("psram");
    }
    features.add("sniff");
#if NRSUITE_ENABLE_NRUGOCHI
    features.add("auto_handshake");
    features.add("nrugochi");
#endif
    features.add("client_detect");
    features.add("deauth");
    features.add("deauth_multi");
    features.add("deauth_detect");
    features.add("beacon");
#if NRSUITE_ENABLE_PORTAL
    features.add("portal");
    features.add("portal_html_offset");
    features.add("portal_html_prestart");
    features.add("html_diag");
#endif
    features.add("network_mode");
    features.add("http_api");
    features.add("network_mode_sta");
    features.add("http_api_network_stop");
    features.add("reboot");
    features.add("stop_all");
    features.add("wps");
    features.add("scan_results_pull");
    features.add("temp_sensor");
    features.add("wps_lock_detect");
    features.add("wps_attempt_detect");
#if WPS_PIXIE_SUPPORTED
    features.add("wps_pixie");
#endif
    features.add("hidden_ap");
    features.add("storage");
    features.add("ld2450");
    features.add("ir_tx");
    features.add("ir_rx");
    features.add("nfc");
    features.add("rfid");
    features.add("pn532");
    // Capability flag: mesh code is present and can be provisioned.
    features.add("mesh_provision");
    // Availability flag: only advertised once valid derived keys exist.
    if (app.mesh.initialized()) {
        features.add("mesh");
    }
#ifdef ENABLE_BLE_HID
    features.add("ble_hid");
    features.add("ble_scan");
    features.add("ble_profile");
    features.add("ble_pin_bruteforce");
#endif
#if STATUS_MSC_SUPPORTED
    features.add("msc");
    features.add("msc_read_chunk");
#endif
#if STATUS_HID_SUPPORTED
    features.add("badusb");
    features.add("pin_bruteforce");
#endif
    resp["sniffing"] = app.sniffer.active();
    resp["client_detecting"] = app.sniffer.active() && app.sniffer.clientOnly();
    resp["oversized_frames"] = proto.oversizedFrameCount();
    app.irRemote.appendStatus(resp);
    app.irRemote.appendPinOptions(resp);
    if (app.sniffer.active()) {
        resp["channel"] = app.sniffer.channel();
    }
#if NRSUITE_ENABLE_PORTAL
    resp["portal"] = app.portal ? app.portal->isRunning() : false;
#else
    resp["portal"] = false;
#endif
#if NRSUITE_ENABLE_NETWORK_MODE
    if (app.networkMode) app.networkMode->appendStatus(resp);
#endif
    resp["beacon"]   = app.beacon.active();
    resp["deauth_detector"] = app.deauthDetector.active();
    resp["hidden_ap"] = app.hiddenApDetector.active();
#ifdef ENABLE_BLE_HID
    if (app.bleScanner) resp["ble_scanning"] = app.bleScanner->scanning();
    if (app.bleProfile) resp["ble_profiling"] = app.bleProfile->active();
#endif
    if (app.deauthDetector.active()) {
        DeauthDetectStats ds = app.deauthDetector.stats();
        resp["deauth_detector_channel"] = app.deauthDetector.channel();
        resp["deauth_detector_hopping"] = app.deauthDetector.hopping();
        resp["deauth_detected"] = ds.detected;
        resp["deauth_detector_sent"] = ds.sent;
        resp["deauth_detector_dropped"] = ds.dropped;
    }
    if (app.hiddenApDetector.active()) {
        HiddenApStats hs = app.hiddenApDetector.stats();
        resp["hidden_ap_channel"] = app.hiddenApDetector.channel();
        resp["hidden_ap_hopping"] = app.hiddenApDetector.hopping();
        resp["hidden_ap_seen"] = hs.hiddenSeen;
        resp["hidden_ap_candidates"] = hs.candidates;
        resp["hidden_ap_resolved"] = hs.resolved;
        resp["hidden_ap_sent"] = hs.sent;
        resp["hidden_ap_dropped"] = hs.dropped;
    }
    if (app.beacon.active()) {
        BeaconStats bs = app.beacon.stats();
        resp["beacon_ssids"] = bs.ssids;
        resp["beacon_sent"]  = bs.sent;
        resp["beacon_channel"] = bs.channel;
    }
    String json;
    serializeJson(resp, json);
    proto.sendRaw(TYPE_RESP, id,
                  reinterpret_cast<const uint8_t*>(json.c_str()),
                  json.length());
}

}  // namespace status_service
