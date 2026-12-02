// portal.h
#pragma once
#include <Arduino.h>
#include <ArduinoJson.h>
#include <FS.h>
#include <ESPAsyncWebServer.h>
#include <DNSServer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include "BridgeProtocol.h"
#include "sniffer.h"
#include "portal_visitor_rules.h"

#ifndef NRSUITE_ENABLE_PORTAL
#define NRSUITE_ENABLE_PORTAL 1
#endif

class PortalManager {
public:
    void begin(BridgeProtocol& proto);
    bool start(const char* ssid, uint8_t channel, const uint8_t* targetBssid = nullptr,
               bool showNotice = true, String* error = nullptr,
               bool dnsHijackEnabled = true,
               uint16_t idleKickSeconds = portal_visitor::kDefaultIdleKickSeconds);
    void stop();
    bool setHtmlChunk(const uint8_t* data, size_t len, bool isLast = false,
                      size_t offset = 0, bool hasOffset = false);
    bool isRunning() const { return _running; }
    bool isCaptureActive() const { return _snifferStarted; }
    bool hasCaptureTarget() const { return _hasTarget; }
    bool isDnsActive() { return _dnsServer != nullptr && _dnsServer->isUp(); }
    uint8_t stationCount() const { return _lastStationCount; }
    uint16_t idleKickSeconds() const { return _idleKickSeconds; }
    bool operatorRegistered() const { return _operatorRegistered; }
    void appendVisitors(JsonArray& out) const;
    void appendVisitorStatus(JsonDocument& doc) const;
    bool registerOperatorFromRequest(AsyncWebServerRequest* request);
    bool kickVisitor(const char* macText, const char* reason, String& result);
    void setApiCaptureEnabled(bool enabled);
    void setRemoteUploadStorageHold(bool hold);
    AsyncWebServer* prepareSharedHttpServer();
    bool startSharedHttpServer();
    bool sharedHttpServerStarted() const { return _httpServerStarted; }
    void appendApiEvents(JsonArray& out, uint32_t since, size_t limit,
                         uint32_t& lastId) const;
    void appendApiSubmissions(JsonArray& out, uint32_t since, size_t limit,
                              uint32_t& lastId) const;
    uint32_t apiEventsLastId() const;
    uint32_t apiSubmissionsLastId() const;
    void update();   // call in loop()

    bool isComplete() const { return _htmlComplete; }
    bool isHtmlReady() const { return _htmlComplete && _htmlLen > 0; }
    size_t getBufferSize() const { return _htmlLen; }
    size_t getExpectedSize() const { return _htmlExpected; }
    const char* getHtmlLastError() const { return _htmlLastError; }
    bool resetHtml(size_t expectedSize = 0);
    bool prepareStorageForStart();


private:
    AsyncWebServer* _server = nullptr;
    bool _httpServerStarted = false;
    DNSServer* _dnsServer = nullptr;
    BridgeProtocol* _proto = nullptr;
    volatile bool _running = false;
    bool _showNotice = true;
    bool _storageMounted = false;
    bool _remoteUploadStorageHold = false;
    bool _apStarted = false;
    bool _snifferStarted = false;
    File _htmlFile;
    uint8_t _targetBssid[6] = {0};
    bool _hasTarget = false;
    bool _htmlComplete = false;
    size_t   _htmlLen    = 0;
    size_t   _htmlExpected = 0;
    char     _htmlLastError[48] = "ok";
    int      _loginAttempts = 0;
    uint8_t  _lastStationCount = 0;
    uint8_t  _portalChannel = 0;
    uint32_t _lastStationCountPollMs = 0;
    TaskHandle_t _deauthTaskHandle = nullptr;
    SemaphoreHandle_t _deauthTaskExit = nullptr;
    static String _servedSnapshot;
    static void deauthTaskFn(void* pvParameters);
    void stopDeauthTask();

    struct VisitorRecord {
        bool active = false;
        bool hasSubmitted = false;
        bool kicked = false;
        bool operatorDevice = false;
        uint8_t mac[6] = {};
        char macText[18] = {};
        char ipText[16] = {};
        char userAgent[65] = {};
        char requestType[24] = {};
        uint32_t firstSeenMs = 0;
        uint32_t lastActivityMs = 0;
        uint32_t lastSubmissionMs = 0;
        uint32_t lastKickMs = 0;
        uint16_t requestCount = 0;
    };

    VisitorRecord _visitors[portal_visitor::kMaxVisitors] = {};
    uint16_t _idleKickSeconds = portal_visitor::kDefaultIdleKickSeconds;
    bool _operatorRegistered = false;
    bool _operatorHasMac = false;
    uint8_t _operatorMac[6] = {};
    char _operatorIp[16] = {};
    uint32_t _lastVisitorKickCount = 0;

    void resetVisitorState();
    VisitorRecord* findVisitorByMac(const uint8_t mac[6]);
    VisitorRecord* findVisitorByIp(const char* ipText);
    VisitorRecord* ensureVisitor(const uint8_t mac[6], const char* ipText);
    void touchVisitor(AsyncWebServerRequest* request, const char* requestType,
                      bool submission = false);
    bool resolveClientMac(AsyncWebServerRequest* request, uint8_t macOut[6]);
    bool isOperatorMac(const uint8_t mac[6]) const;
    bool deauthVisitor(VisitorRecord& visitor, const char* reason, String* result = nullptr);
    void kickIdleVisitors(uint32_t nowMs);
    void syncVisitorsFromAp(uint32_t nowMs);

    struct ApiCaptureState;
    ApiCaptureState* _apiCapture = nullptr;

    bool setupDNSSpoof();
    bool setupHttpServer(String* error);
    void setupRoutes();
    void teardownServerAndDns();
    bool rejectIfNotRunning(AsyncWebServerRequest* request);
    void recordApiEvent(const char* type, const JsonDocument& event);
    void recordSubmission(const JsonDocument& event);
    void cleanupFailedStart();
    void stopInternal(bool releaseStorage);
    bool restoreIdleAp();
    void emitClientSeen(AsyncWebServerRequest* request, const char* requestType,
                        bool submission = false);
    bool emitCaptiveData(AsyncWebServerRequest* request, const char* requestType,
                         bool ignoreAttemptArg = false);
    String loadingPlaceholder() const;
    String noticePage() const;
    void sendLandingResponse(AsyncWebServerRequest* request);
    void sendPortalContent(AsyncWebServerRequest* request);
    bool mountPortalStorage();
    void unmountPortalStorage();

};

extern PortalManager portal;