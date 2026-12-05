#include <Arduino.h>
#include "NrDebugLog.h"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <ArduinoJson.h>
#include <soc/soc_caps.h>
#include <esp_wifi.h>
#include "BridgeProtocol.h"
#include "sniffer.h"
#include "portal.h"
#include "beacon.h"
#include "deauth_detector.h"
#include "DeauthRules.h"
#include "DeauthMultiRules.h"
#include "hidden_ap.h"
#include "mesh.h"
#include "pin_bruteforce.h"
#include "ld2450.h"
#include "ir_remote.h"
#include "pn532_nfc.h"
#include "network_mode.h"
#include "remote_scan.h"
#include "remote_handshake_capture.h"
#include "app/AppContext.h"
#include "app/BleDiagnostics.h"
#include "app/CommandRouter.h"
#include "core/RadioCoordinator.h"
#include "commands/deauth_commands.h"
#include "commands/ld2450_commands.h"
#include "core/regulatory.h"
#include "core/wifi_channels.h"
#include "core/mac_utils.h"
#include "core/wifi_band.h"
#include "modules/wifi_scan/WifiScanService.h"
#include "wifi_scan_utils.h"
#include "wps_pixie.h"
#include "wps_lock_detector.h"
#include "wps_attempt_detector.h"
#include "scan_results.h"
#include "mbedtls/base64.h"
#include "Preferences.h"

#define FW_VERSION "1.0.1"

#ifndef NRSUITE_ENABLE_NRUGOCHI
#define NRSUITE_ENABLE_NRUGOCHI 1
#endif

#ifndef LD2450_BOOT_START
#define LD2450_BOOT_START 0
#endif
#ifndef LD2450_BOOT_DEBUG
#define LD2450_BOOT_DEBUG 0
#endif

#ifdef ENABLE_BLE_HID
#include "ble_hid.h"
#include "ble_scanner.h"
#include "ble_profile.h"
#include "ble_pin_bruteforce.h"
#endif

#if defined(CONFIG_IDF_TARGET_ESP32)
extern "C" uint8_t temprature_sens_read();
#elif defined(SOC_TEMP_SENSOR_SUPPORTED)
#include "driver/temperature_sensor.h"
#endif

#if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
    #define MSC_SUPPORTED 1
    #define HID_SUPPORTED 1
    #include "mass_storage.h"
    #include "FileUpload.h"
    #include "UsbHID.h"
#else
    #define MSC_SUPPORTED 0
    #define HID_SUPPORTED 0
#endif


// ── Chip name ────────────────────────────────────────────────────────────────
#if defined(CONFIG_IDF_TARGET_ESP32C3)
    #define CHIP_NAME "ESP32-C3"
#elif defined(CONFIG_IDF_TARGET_ESP32C5)
    #define CHIP_NAME "ESP32-C5"
#elif defined(CONFIG_IDF_TARGET_ESP32S3)
    #define CHIP_NAME "ESP32-S3"
#elif defined(CONFIG_IDF_TARGET_ESP32S2)
    #define CHIP_NAME "ESP32-S2"
    #define LED_PIN 17
#else
    #define CHIP_NAME "ESP32"
#endif

#if defined(CONFIG_IDF_TARGET_ESP32S2) || \
    defined(CONFIG_IDF_TARGET_ESP32S3) || \
    defined(CONFIG_IDF_TARGET_ESP32C3) || \
    defined(CONFIG_IDF_TARGET_ESP32C5) || \
    defined(CONFIG_IDF_TARGET_ESP32C6)
    #define NRSUITE_HAS_NATIVE_USB 1
#else
    #define NRSUITE_HAS_NATIVE_USB 0
#endif

#if NRSUITE_HAS_NATIVE_USB
BridgeProtocol proto(Serial, "usb_cdc");
#else
BridgeProtocol proto(Serial, "uart0");
#endif
Sniffer        sniffer;
#if NRSUITE_ENABLE_PORTAL
PortalManager  portal;
#endif
BeaconSpammer  beacon;
DeauthDetector deauthDetector;
HiddenApDetector hiddenApDetector;
MeshManager    mesh;
Ld2450         ld2450;
IrRemote       irRemote;
Pn532Nfc       pn532Nfc;
#if NRSUITE_ENABLE_NETWORK_MODE
NetworkModeManager networkMode;
#endif
WpsPixieManager wpsPixie;
WpsLockDetector wpsLockDetector;
WpsAttemptDetector wpsAttemptDetector;
ScanResultStore scanResults;
#ifdef ENABLE_BLE_HID
BleScanner bleScanner;
BleProfile bleProfile;
#endif

AppContext appContext{
    proto,
    sniffer,
    beacon,
    deauthDetector,
    hiddenApDetector,
    mesh,
    ld2450,
    irRemote,
    pn532Nfc,
    wpsPixie,
    wpsLockDetector,
    wpsAttemptDetector,
    scanResults,
    wifiScanService,
#if NRSUITE_ENABLE_PORTAL
    &portal,
#else
    nullptr,
#endif
#if NRSUITE_ENABLE_NETWORK_MODE
    &networkMode,
#else
    nullptr,
#endif
#ifdef ENABLE_BLE_HID
    &bleScanner,
    &bleProfile,
#endif
};

// ── Persistent device ID ─────────────────────────────────────────────────────
static String getDeviceId() {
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

// ── Internal chip temperature ────────────────────────────────────────────────
#if defined(CONFIG_IDF_TARGET_ESP32)
static bool readChipTemperatureC(float& outCelsius) {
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
static temperature_sensor_handle_t gTempSensor = nullptr;
static bool gTempSensorInitAttempted = false;

static bool readChipTemperatureC(float& outCelsius) {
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
static bool readChipTemperatureC(float&) {
    return false;
}
#endif

// ── IDF-level scan ───────────────────────────────────────────────────────────
#if NRSUITE_ENABLE_PORTAL
static uint16_t g_lastHtmlSeq = 0xFFFF;
#endif


static bool parseMac(const char* str, uint8_t out[6]) {
    return mac_utils::parse(str, out);
}

// Radio transitions are owned by RadioCoordinator. main.cpp only supplies the
// deauth task stop hooks until that domain is extracted.
static void stopAllModules() {
    radioCoordinator.stopAllModules(appContext);
}

static void radioIdle() {
    radioCoordinator.idle(appContext);
}


// ── Command Handler ──────────────────────────────────────────────────────────
void handleCmdImpl(uint8_t id, JsonDocument& doc) {
    const char* cmd = doc["cmd"] | "";
    if (cmd[0] == '\0') {
        proto.sendResp(id, false, "missing cmd");
        return;
    }

    CommandContext commandContext{appContext, proto, stopAllModules, radioIdle, sniffer, scanResults, wifiScanService};
    if (dispatchRoutedCommand(id, doc, commandContext)) return;

    // ── STATUS ────────────────────────────────────────────────────────────
    else if (strcmp(cmd, "STATUS") == 0 || strcmp(cmd, "HEAP") == 0) {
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
        if (readChipTemperatureC(chipTempC)) {
            resp["temp_c"] = roundf(chipTempC * 10.0f) / 10.0f;
        }
        resp["transport"] = proto.activeTransportName();
        resp["chip"]      = CHIP_NAME;
        resp["proto"]       = 1;
        resp["proto_minor"] = 4;
        resp["fw"]          = FW_VERSION;
        resp["device_id"] = getDeviceId();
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
        if (mesh.initialized()) {
            features.add("mesh");
        }
            #if MSC_SUPPORTED
            features.add("msc");
            features.add("msc_read_chunk");
        #endif
        #if HID_SUPPORTED
            features.add("badusb");
            features.add("pin_bruteforce");
        #endif
        resp["sniffing"] = sniffer.active();
        resp["client_detecting"] = sniffer.active() && sniffer.clientOnly();
        resp["oversized_frames"] = proto.oversizedFrameCount();
        irRemote.appendStatus(resp);
        irRemote.appendPinOptions(resp);
        if (sniffer.active()) {
            resp["channel"] = sniffer.channel();
        }
        #if NRSUITE_ENABLE_PORTAL
        resp["portal"]   = portal.isRunning();
        #else
        resp["portal"]   = false;
        #endif
#if NRSUITE_ENABLE_NETWORK_MODE
        networkMode.appendStatus(resp);
#endif
        resp["beacon"]   = beacon.active();
        resp["deauth_detector"] = deauthDetector.active();
        resp["hidden_ap"] = hiddenApDetector.active();
        #ifdef ENABLE_BLE_HID
            resp["ble_scanning"] = bleScanner.scanning();
            resp["ble_profiling"] = bleProfile.active();
        #endif
        if (deauthDetector.active()) {
            DeauthDetectStats ds = deauthDetector.stats();
            resp["deauth_detector_channel"] = deauthDetector.channel();
            resp["deauth_detector_hopping"] = deauthDetector.hopping();
            resp["deauth_detected"] = ds.detected;
            resp["deauth_detector_sent"] = ds.sent;
            resp["deauth_detector_dropped"] = ds.dropped;
        }
        if (hiddenApDetector.active()) {
            HiddenApStats hs = hiddenApDetector.stats();
            resp["hidden_ap_channel"] = hiddenApDetector.channel();
            resp["hidden_ap_hopping"] = hiddenApDetector.hopping();
            resp["hidden_ap_seen"] = hs.hiddenSeen;
            resp["hidden_ap_candidates"] = hs.candidates;
            resp["hidden_ap_resolved"] = hs.resolved;
            resp["hidden_ap_sent"] = hs.sent;
            resp["hidden_ap_dropped"] = hs.dropped;
        }
        if (beacon.active()) {
            BeaconStats bs = beacon.stats();
            resp["beacon_ssids"] = bs.ssids;
            resp["beacon_sent"]  = bs.sent;
            resp["beacon_channel"] = bs.channel;
        }
        String json; serializeJson(resp, json);
        proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    }

    else {
        proto.sendResp(id, false, "unknown command");
    }
}

void handleAck(uint32_t chunk_index) {
    sniffer.onAck(chunk_index);
}

static bool shouldLogMemoryCommand(const char* cmd) {
    if (!cmd || cmd[0] == '\0') return false;
    return strcmp(cmd, "SCAN_WIFI") == 0 ||
           strcmp(cmd, "DEAUTH") == 0 ||
           strcmp(cmd, "DEAUTH_BURST") == 0 ||
           strcmp(cmd, "WPS_PIXIE_ATTEMPT") == 0 ||
           strstr(cmd, "START") != nullptr ||
           strstr(cmd, "STOP") != nullptr;
}

static void handleCmdWithMemoryLog(uint8_t id, JsonDocument& doc) {
    const char* cmd = doc["cmd"] | "";
    if (!shouldLogMemoryCommand(cmd)) {
        handleCmdImpl(id, doc);
        return;
    }

    const uint32_t startedMs = millis();
    const uint32_t freeBefore = ESP.getFreeHeap();
    handleCmdImpl(id, doc);
    const uint32_t endedMs = millis();

    // Keep diagnostics out of the UART protocol stream. On UART-only builds
    // Serial is the protocol transport, so a raw printf would corrupt frames.
    JsonDocument mem;
    mem["cmd"] = cmd[0] ? cmd : "unknown";
    mem["start_ms"] = startedMs;
    mem["end_ms"] = endedMs;
    mem["duration_ms"] = endedMs - startedMs;
    mem["free_before"] = freeBefore;
    mem["free_after"] = ESP.getFreeHeap();
    mem["min_free"] = ESP.getMinFreeHeap();
    mem["largest"] = ESP.getMaxAllocHeap();
    mem["psram_total"] = ESP.getPsramSize();
    mem["psram_free"] = ESP.getFreePsram();
    mem["transport"] = proto.activeTransportName();
    proto.sendEvent("mem", mem);
}

void sendHeartbeat() {
    static uint32_t last = 0;
    if (millis() - last < 5000) return;
    last = millis();

    // Keep the heartbeat independent of ArduinoJson dynamic allocation. On S2
    // the JSON document path has been observed producing an empty object,
    // while the protocol frame itself remained valid. A fixed stack buffer
    // guarantees the monitor always receives a readable heartbeat payload.
    char payload[128];
    const int length = std::snprintf(
        payload,
        sizeof(payload),
        "{\"uptime\":%lu,\"heap\":%lu,\"type\":\"heartbeat\",\"transport\":\"%s\"}",
        static_cast<unsigned long>(millis()),
        static_cast<unsigned long>(ESP.getFreeHeap()),
        proto.activeTransportName());
    if (length <= 0) return;
    const size_t payloadLength = std::min<size_t>(
        static_cast<size_t>(length),
        sizeof(payload) - 1);
    proto.sendRaw(
        TYPE_EVENT,
        0,
        reinterpret_cast<const uint8_t*>(payload),
        static_cast<uint32_t>(payloadLength));
}

// ── Setup ──────────────────────────────────────────────────────────────────
#if defined(CONFIG_IDF_TARGET_ESP32)
// ESP32 DevKit V1 clone boards commonly expose the onboard LED on GPIO2.
// LED_BUILTIN is not defined by the generic esp32 PlatformIO variant.
constexpr uint8_t NRSUITE_CLASSIC_STATUS_LED = 2;
static void classicBootLedPattern() {
    pinMode(NRSUITE_CLASSIC_STATUS_LED, OUTPUT);
    for (uint8_t i = 0; i < 3; ++i) {
        digitalWrite(NRSUITE_CLASSIC_STATUS_LED, HIGH);
        delay(90);
        digitalWrite(NRSUITE_CLASSIC_STATUS_LED, LOW);
        delay(140);
    }
}
static void classicLoopLedTick() {
    static uint32_t lastToggleMs = 0;
    static bool ledOn = false;
    const uint32_t now = millis();
    if (now - lastToggleMs < 1000U) return;
    lastToggleMs = now;
    ledOn = !ledOn;
    digitalWrite(NRSUITE_CLASSIC_STATUS_LED, ledOn ? HIGH : LOW);
}
#endif

void setup() {
    #if defined(CONFIG_IDF_TARGET_ESP32)
        // Diagnostic only: 3 quick flashes = CPU entered setup. A repeating
        // 3-flash pattern means the board is resetting before setup completes.
        classicBootLedPattern();
    #endif
    #if CONFIG_IDF_TARGET_ESP32S2 || CONFIG_IDF_TARGET_ESP32S3
        Keyboard.begin();
        Preferences prefs;
        prefs.begin("boot", false);
        bool mscMode = prefs.getBool("msc_mode", false);

        if (mscMode) prefs.putBool("msc_mode", false);


        prefs.end();

        #if (MSC_SUPPORTED || HID_SUPPORTED)
        if (mscMode) {
            MassStorage::setup();   // USB.begin() called fresh, nothing else has touched USB yet
            while (true) delay(1000);
        } else if (UsbHID::runIfArmed()) {
            // BadUSB keeps priority for the native HID boot path.
            while (true) delay(1500);
        } else if (pinBruteforce.runIfArmed()) {
            // One-shot HID session, like BadUSB. Keep the device in HID mode
            // until the user unplugs/replugs it, then re-arm from the app.
            while (true) delay(1500);
        }
        #endif
    #endif

#if NRSUITE_HAS_NATIVE_USB
    // Native USB CDC/JTAG is the primary protocol transport.
    Serial.begin(115200);
    // UART0 is the second protocol transport for devkits that expose a
    // USB-to-UART bridge alongside the native USB port.
    Serial0.setRxBufferSize(4096);
    Serial0.begin(115200);
    proto.addTransport(Serial0, "uart0");
#else
    Serial.setRxBufferSize(4096);
    Serial.begin(115200);
#endif
    delay(150);

    ld2450BootStart();

    #if defined(CONFIG_IDF_TARGET_ESP32S2)
        pinMode(LED_PIN, OUTPUT);
    #endif

    // ── ONE-TIME radio init: APSTA and nothing else ever again ──────────────
    // ★ FIXED: removed the redundant first AP config block.
    // The one and only WiFi.mode() call is right here.
    WiFi.mode(WIFI_MODE_APSTA);
    // Captive-portal and injection workflows need deterministic AP latency.
    // Modem sleep can buffer packets for seconds and looks like packet loss to
    // clients, especially on classic ESP32 targets.
    WiFi.setSleep(false);
    esp_wifi_set_ps(WIFI_PS_NONE);
    regulatory::applyStoredWifiCountry();

    // Configure a hidden, protected AP so WIFI_IF_AP is always valid for TX
    // without exposing the Arduino default open ESP_XXXXXX SoftAP.
    {
        char idleSsid[24]{};
        char idlePass[9]{};
        static const char kIdleChars[] =
            "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        const uint32_t seed = esp_random();
        snprintf(idleSsid, sizeof(idleSsid), "NRSuite-Idle-%06x", seed & 0xffffff);
        for (size_t i = 0; i < 8; ++i) {
            idlePass[i] = kIdleChars[(seed >> ((i % 4) * 8)) % (sizeof(kIdleChars) - 1)];
        }
        idlePass[8] = '\0';
        WiFi.softAP(idleSsid, idlePass, 1, 1, 1);
    }

    // Ensure promiscuous is OFF at boot
    esp_wifi_set_promiscuous(false);

    // Initialise subsystems
    radioCoordinator.setDeauthStopCallback(stopDeauthRuntime);
    proto.begin();
    proto.onCmd(handleCmdWithMemoryLog);
    proto.onAck(handleAck);

    #if NRSUITE_ENABLE_PORTAL
    proto.onHtml([](const uint8_t* data, size_t len) {
        if (len < 3) return;  // need at least seq(2) + isLast(1)

        uint16_t seq;
        memcpy(&seq, data, 2);
        bool isLast = data[2] != 0;
        const uint8_t* payload = data + 3;
        size_t payloadLen = len - 3;

        if (g_lastHtmlSeq != 0xFFFF && seq <= g_lastHtmlSeq) {
            // old or duplicate chunk — already applied, just re-ACK, don't reapply
        } else {
            portal.setHtmlChunk(payload, payloadLen, isLast);
            g_lastHtmlSeq = seq;
        }

        JsonDocument doc;
        doc["ok"]  = true;
        doc["seq"] = seq;
        String json;
        serializeJson(doc, json);
        proto.sendRaw(TYPE_RESP, 0, (const uint8_t*)json.c_str(), json.length());
    });
    #endif


    sniffer.begin(proto);
    #if NRSUITE_ENABLE_PORTAL
    portal.begin(proto);
    #endif
#if NRSUITE_ENABLE_NETWORK_MODE
    networkMode.begin(proto, getDeviceId().c_str(), FW_VERSION, CHIP_NAME);
#endif
    beacon.begin(proto);
    deauthDetector.begin(proto);
    hiddenApDetector.begin(proto);
    mesh.begin(proto, getDeviceId().c_str(), CHIP_NAME);
    pinBruteforce.begin(proto);
    irRemote.begin(proto);
    pn532Nfc.begin(proto);
    wpsPixie.begin(proto);
    wpsLockDetector.begin(proto);
    wpsAttemptDetector.begin(proto);
    #ifdef ENABLE_BLE_HID
        bleScanner.begin(proto);
        bleProfile.begin(proto);
        blePinBruteforce.begin(proto);
        #ifdef NRSUITE_BLE_HEAP_DIAGNOSTIC
        BleHid::setPairingCompleteDiagnosticCallback([](bool success) {
            sendBleHeapDiagnostic(proto, success
                ? "ble_pairing_complete"
                : "ble_pairing_failed");
        });
        #endif
    #endif

    #if defined(CONFIG_IDF_TARGET_ESP32)
        // Single long flash = full setup reached the main loop.
        digitalWrite(NRSUITE_CLASSIC_STATUS_LED, HIGH);
        delay(400);
        digitalWrite(NRSUITE_CLASSIC_STATUS_LED, LOW);
    #endif
}

// ── Loop ───────────────────────────────────────────────────────────────────
void loop() {
    #if defined(CONFIG_IDF_TARGET_ESP32)
        classicLoopLedTick();
    #endif
    proto.update();
    sendHeartbeat();
    
    sniffer.processQueue();
    #if NRSUITE_ENABLE_PORTAL
    const bool portalOwnsRadio = portal.isRunning();
    portal.update();
    #else
    const bool portalOwnsRadio = false;
    #endif
#if NRSUITE_ENABLE_NETWORK_MODE
    networkMode.update();
#endif

    if (!portalOwnsRadio) {
        sniffer.handleHop();
        beacon.update();
        deauthDetector.update();
        hiddenApDetector.update();
        mesh.update();
    }
    pinBruteforce.update();
    #ifdef ENABLE_BLE_HID
        blePinBruteforce.update();
    #endif
    ld2450.update();
    emitLd2450Events();
    irRemote.update();
    pn532Nfc.update();
    wpsPixie.update();
    wpsAttemptDetector.update();
    #ifdef ENABLE_BLE_HID
        bleScanner.update();
        bleProfile.update();
    #endif

    static uint32_t lastRefresh = 0;
    if (millis() - lastRefresh > 2500) {
        lastRefresh = millis();
        if (sniffer.active()) {
            // 
        }
    }
}