// network_mode.h
#pragma once

#ifndef NRSUITE_ENABLE_NETWORK_MODE
#define NRSUITE_ENABLE_NETWORK_MODE 1
#endif

#include <Arduino.h>
#include <ArduinoJson.h>
#include <ESPAsyncWebServer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include "BridgeProtocol.h"
#include "core/wifi_channels.h"

/**
 * Persisted management AP / STA mode and the small authenticated HTTP API.
 *
 * The network API is deliberately read-only in this first phase. It exposes an
 * explicit status endpoint only; it is not a bridge to the USB command surface.
 */
class NetworkModeManager {
public:
    void begin(BridgeProtocol& proto, const char* deviceId, const char* firmwareVersion,
               const char* chipName);
    void update();

    bool startAccessPoint(const char* ssid, const char* password, uint8_t channel,
                          bool hidden, bool autoStart, String& error);
    bool startStation(const char* ssid, const char* password, bool autoStart,
                      String& error);
    void stop(bool disarmAutoStart = true);

    bool running() const { return _running; }
    const char* modeName() const;
    const char* ipAddress() const;
    bool apiKeyConfigured() const { return _apiKeyConfigured; }
    const char* apiKeyId() const { return _apiKeyId; }

    void appendStatus(JsonDocument& doc);

    // USB-only key management. The generated token is returned exactly once;
    // only its SHA-256 hash is persisted.
    bool rotateApiKey(String& tokenOut, String& keyIdOut, String& error);
    bool clearApiKey();

private:
    enum class Mode : uint8_t {
        Off = 0,
        AccessPoint = 1,
        Station = 2,
    };

    BridgeProtocol* _proto = nullptr;
    char _deviceId[32] = {};
    char _firmwareVersion[32] = {};
    char _chipName[24] = {};

    AsyncWebServer* _apiServer = nullptr;
    bool _apiServerStarted = false;
    bool _apiRoutesReady = false;

    bool _running = false;
    Mode _mode = Mode::Off;
    char _ssid[33] = {};
    char _password[65] = {};
    uint8_t _channel = 6;
    bool _hidden = false;
    bool _autoStart = false;
    bool _staConnected = false;
    uint32_t _lastStaPollMs = 0;

    bool _apiKeyConfigured = false;
    char _apiKeyId[17] = {};
    uint8_t _apiKeyHash[32] = {};

    volatile bool _apiStopRequested = false;
    uint32_t _apiStopRequestedAtMs = 0;

    enum class PendingPortalAction : uint8_t {
        None = 0,
        Start = 1,
        Stop = 2,
    };

    PendingPortalAction _pendingPortalAction = PendingPortalAction::None;
    uint32_t _pendingPortalActionAtMs = 0;
    char _pendingPortalSsid[33] = {};
    char _pendingPortalMode[16] = {};
    char _activePortalMode[16] = {};
    uint32_t _activePortalSessionId = 0;
    uint8_t _pendingPortalTargetBssid[6] = {};
    bool _pendingPortalHasTarget = false;
    uint8_t _pendingPortalChannel = 6;
    bool _pendingPortalShowNotice = false;
    bool _pendingPortalDnsHijack = true;
    uint16_t _pendingPortalIdleKickSeconds = 120;
    char _pendingHandshakeId[40] = {};
    char _activeHandshakeId[40] = {};
    char _remotePortalLastError[80] = {};

    bool _pendingCaptureStart = false;
    uint32_t _pendingCaptureAtMs = 0;
    uint32_t _captureSessionId = 0;
    uint8_t _captureBssid[6] = {};
    uint8_t _captureChannel = 6;
    uint32_t _captureTimeoutMs = 30000;
    bool _captureDeauthEnabled = true;
    bool _captureActive = false;
    uint32_t _captureStartedAtMs = 0;
    TaskHandle_t _captureDeauthTask = nullptr;
    SemaphoreHandle_t _captureDeauthExited = nullptr;
    volatile bool _captureDeauthStop = false;
    char _remoteCaptureLastError[64] = {};
    bool _networkStorageHeld = false;
    uint32_t _networkStorageLastUsedAtMs = 0;
    bool _portalResourcesReleasePending = false;
    uint32_t _portalResourcesReleaseAtMs = 0;
    bool _rebootRequested = false;
    uint32_t _rebootAtMs = 0;

    bool _remoteScanRequested = false;
    bool _remoteScanRunning = false;
    uint32_t _remoteScanRequestedAtMs = 0;
    uint32_t _remoteScanSettleMs = 900;
    uint16_t _remoteScanDwellMs = 300;
    WifiBandMode _remoteScanBandMode = WifiBandMode::BAND_2G;
    uint32_t _remoteScanId = 0;
    size_t _remoteScanCount = 0;
    char _remoteScanError[64] = {};

    void loadPersistedConfig();
    bool savePersistedConfig(bool autoStart);
    void applyBootMode();
    void disconnectStation();
    void restoreIdleAp();
    bool restoreManagementAp();
    void processPendingPortalAction();
    void processPendingRemoteCapture();
    void processPendingRemoteScan();
    void startCaptureDeauthTask();
    void stopCaptureDeauthTask();
    void finishRemoteCapture(const char* error);
    bool ensureNetworkStorage(const char* reason);
    void touchNetworkStorage();
    static void captureDeauthTaskFn(void* arg);

    bool ensureApiServer();
    void setupApiRoutes();
    bool authorizeRequest(AsyncWebServerRequest* request);
    void sendJson(AsyncWebServerRequest* request, int code, const String& json);
    void sendApiError(AsyncWebServerRequest* request, int code, const char* error);
    bool loadApiKeyHash();
    bool saveApiKey(const char* token, const char* keyId);
    const char* currentIp() const;
};

extern NetworkModeManager networkMode;
