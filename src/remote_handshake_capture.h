// remote_handshake_capture.h
#pragma once

#ifndef NRSUITE_ENABLE_REMOTE_CAPTURE
#define NRSUITE_ENABLE_REMOTE_CAPTURE 1
#endif

#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/semphr.h>
#include <freertos/task.h>
#include "sniffer.h"

struct RemoteHandshakeStatus {
    bool active = false;
    bool handshakeReady = false;
    bool beaconIncluded = false;
    bool m1Seen = false;
    bool m2Seen = false;
    bool m3Seen = false;
    bool m4Seen = false;
    uint32_t sessionId = 0;
    uint32_t framesSeen = 0;
    uint32_t dropped = 0;
    uint32_t fileSize = 0;
    char bssid[18] = {};
    char station[18] = {};
    char ssid[33] = {};
    char error[48] = {};
};

/**
 * Persists the first complete target M1/M2 handshake to a single PCAP file.
 *
 * The Wi-Fi callback only enqueues candidate frames. A dedicated worker parses
 * and writes them, so flash/FS work can never run in the promiscuous callback.
 */
class RemoteHandshakeCapture {
public:
    static RemoteHandshakeCapture& instance();

    bool start(uint32_t sessionId, const uint8_t targetBssid[6]);
    void stop();
    void clear();
    void recoverSavedFile();
    void submitFrame(const CapturedFrame& frame);

    RemoteHandshakeStatus status() const;
    bool readFileChunk(size_t offset, size_t limit, uint8_t* out, size_t& outLength,
                       size_t& totalSize) const;

    static constexpr const char* kFilePath = "/portal/handshake.pcap";
    static constexpr const char* kTempPath = "/portal/handshake.pcap.tmp";
    static constexpr uint16_t kQueueDepth = 6;
    static constexpr uint8_t kMaxCandidates = 4;

private:
public:
    RemoteHandshakeCapture() = default;
    RemoteHandshakeCapture(const RemoteHandshakeCapture&) = delete;
    RemoteHandshakeCapture& operator=(const RemoteHandshakeCapture&) = delete;

    struct Candidate {
        bool used = false;
        uint8_t station[6] = {};
        uint8_t bssid[6] = {};
        uint64_t replayCounter = 0;
        uint32_t timestampMs = 0;
        uint8_t channel = 0;
        int8_t rssi = 0;
        uint16_t length = 0;
        uint8_t data[SNIFF_SNAPLEN] = {};
    };

    struct ParsedEapol {
        enum class Kind : uint8_t { None, M1, M2, M3, M4 };
        Kind kind = Kind::None;
        uint8_t bssid[6] = {};
        uint8_t station[6] = {};
        uint64_t replayCounter = 0;
    };

    static void taskEntry(void* arg);
    void taskLoop();
    void handleFrame(const CapturedFrame& frame);
    void handleBeacon(const CapturedFrame& frame);
    void handleEapol(const CapturedFrame& frame, const ParsedEapol& parsed);
    bool writeHandshake(const Candidate& candidate, const CapturedFrame& m2);
    void finishTask();

    ParsedEapol parseEapol(const CapturedFrame& frame) const;
    bool isTargetBeacon(const CapturedFrame& frame, uint8_t bssidOut[6],
                        char ssidOut[33]) const;

    static void copyMac(const uint8_t mac[6], char out[18]);
    static bool sameMac(const uint8_t a[6], const uint8_t b[6]);

    mutable portMUX_TYPE _mux = portMUX_INITIALIZER_UNLOCKED;
    QueueHandle_t _queue = nullptr;
    TaskHandle_t _task = nullptr;
    SemaphoreHandle_t _exited = nullptr;

    volatile bool _accepting = false;
    volatile bool _stopRequested = false;
    volatile bool _recoveryChecked = false;

    uint8_t _targetBssid[6] = {};
    char _targetSsid[33] = {};
    bool _haveBeacon = false;
    uint16_t _beaconLength = 0;
    uint32_t _beaconTimestampMs = 0;
    uint8_t _beaconChannel = 0;
    int8_t _beaconRssi = 0;
    uint8_t _beaconData[SNIFF_SNAPLEN] = {};
    Candidate _candidates[kMaxCandidates] = {};

    RemoteHandshakeStatus _status = {};
};

extern RemoteHandshakeCapture remoteHandshakeCapture;
