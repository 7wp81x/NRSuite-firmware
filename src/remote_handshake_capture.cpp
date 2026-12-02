// remote_handshake_capture.cpp
#include "remote_handshake_capture.h"
#if NRSUITE_ENABLE_REMOTE_CAPTURE
#include "storage_fs.h"
#include "NrDebugLog.h"

#include <algorithm>
#include <cstring>

namespace {
constexpr uint32_t PCAP_MAGIC = 0xA1B2C3D4UL;
constexpr uint16_t PCAP_VERSION_MAJOR = 2;
constexpr uint16_t PCAP_VERSION_MINOR = 4;
constexpr uint32_t PCAP_SNAPLEN = 65535;
constexpr uint32_t PCAP_LINKTYPE_IEEE802_11_RADIOTAP = 127;
constexpr size_t RADIOTAP_LENGTH = 13;

#pragma pack(push, 1)
struct RadiotapHeader {
    uint8_t version;
    uint8_t pad;
    uint16_t length;
    uint32_t present;
    uint16_t chanFreq;
    uint16_t chanFlags;
    int8_t dbmSignal;
};
#pragma pack(pop)

static_assert(sizeof(RadiotapHeader) == RADIOTAP_LENGTH, "radiotap layout changed");

uint16_t channelToFreqMHz(uint8_t channel) {
    if (channel >= 1 && channel <= 13) return static_cast<uint16_t>(2407 + channel * 5);
    if (channel == 14) return 2484;
    if (channel >= 36) return static_cast<uint16_t>(5000 + channel * 5);
    return 2412;
}

bool writeExact(File& file, const void* data, size_t length) {
    return file.write(static_cast<const uint8_t*>(data), length) == length;
}

bool writeU16(File& file, uint16_t value) {
    const uint8_t bytes[2] = {
        static_cast<uint8_t>(value & 0xFF),
        static_cast<uint8_t>((value >> 8) & 0xFF),
    };
    return writeExact(file, bytes, sizeof(bytes));
}

bool writeU32(File& file, uint32_t value) {
    const uint8_t bytes[4] = {
        static_cast<uint8_t>(value & 0xFF),
        static_cast<uint8_t>((value >> 8) & 0xFF),
        static_cast<uint8_t>((value >> 16) & 0xFF),
        static_cast<uint8_t>((value >> 24) & 0xFF),
    };
    return writeExact(file, bytes, sizeof(bytes));
}

bool writePcapGlobalHeader(File& file) {
    return writeU32(file, PCAP_MAGIC) &&
           writeU16(file, PCAP_VERSION_MAJOR) &&
           writeU16(file, PCAP_VERSION_MINOR) &&
           writeU32(file, 0) &&
           writeU32(file, 0) &&
           writeU32(file, PCAP_SNAPLEN) &&
           writeU32(file, PCAP_LINKTYPE_IEEE802_11_RADIOTAP);
}

bool writePcapPacket(File& file, const CapturedFrame& frame) {
    RadiotapHeader radiotap = {};
    radiotap.version = 0;
    radiotap.pad = 0;
    radiotap.length = sizeof(RadiotapHeader);
    radiotap.present = (1u << 3) | (1u << 5);
    radiotap.chanFreq = channelToFreqMHz(frame.channel);
    radiotap.chanFlags = 0x00A0;
    radiotap.dbmSignal = frame.rssi;

    const uint32_t seconds = frame.timestampMs / 1000UL;
    const uint32_t micros = (frame.timestampMs % 1000UL) * 1000UL;
    const uint32_t includedLength = RADIOTAP_LENGTH + frame.cap_len;
    const uint32_t originalLength = RADIOTAP_LENGTH + frame.orig_len;

    return writeU32(file, seconds) &&
           writeU32(file, micros) &&
           writeU32(file, includedLength) &&
           writeU32(file, originalLength) &&
           writeExact(file, &radiotap, sizeof(radiotap)) &&
           writeExact(file, frame.data, frame.cap_len);
}

bool parseSsidIe(const uint8_t* data, size_t length, char out[33]) {
    if (!data || !out || length < 2) return false;
    size_t offset = 0;
    while (offset + 2 <= length) {
        const uint8_t id = data[offset];
        const uint8_t ieLength = data[offset + 1];
        if (offset + 2 + ieLength > length) break;
        if (id == 0) {
            const size_t copyLength = std::min<size_t>(ieLength, 32);
            memcpy(out, data + offset + 2, copyLength);
            out[copyLength] = '\0';
            return copyLength > 0;
        }
        offset += static_cast<size_t>(2 + ieLength);
    }
    return false;
}
}  // namespace

RemoteHandshakeCapture remoteHandshakeCapture;

RemoteHandshakeCapture& RemoteHandshakeCapture::instance() {
    return remoteHandshakeCapture;
}

void RemoteHandshakeCapture::copyMac(const uint8_t mac[6], char out[18]) {
    if (!out) return;
    snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

bool RemoteHandshakeCapture::sameMac(const uint8_t a[6], const uint8_t b[6]) {
    return a && b && memcmp(a, b, 6) == 0;
}

bool RemoteHandshakeCapture::start(uint32_t sessionId, const uint8_t targetBssid[6]) {
    if (!targetBssid) return false;
    stop();
    if (_task) {
        portENTER_CRITICAL(&_mux);
        snprintf(_status.error, sizeof(_status.error), "capture_task_stop_timeout");
        portEXIT_CRITICAL(&_mux);
        return false;
    }

    portENTER_CRITICAL(&_mux);
    memset(&_status, 0, sizeof(_status));
    _status.sessionId = sessionId;
    copyMac(targetBssid, _status.bssid);
    _status.error[0] = '\0';
    portEXIT_CRITICAL(&_mux);

    if (!_queue) {
        _queue = xQueueCreate(kQueueDepth, sizeof(CapturedFrame));
    }
    if (!_exited) {
        _exited = xSemaphoreCreateBinary();
    }
    if (!_queue || !_exited) {
        portENTER_CRITICAL(&_mux);
        snprintf(_status.error, sizeof(_status.error), "capture_queue_alloc_failed");
        portEXIT_CRITICAL(&_mux);
        return false;
    }
    while (xSemaphoreTake(_exited, 0) == pdTRUE) {}

    StorageGuard guard;
    if (!guard.locked()) return false;
    StorageLease storageLease(true);
    if (!storageLease.held()) {
        portENTER_CRITICAL(&_mux);
        snprintf(_status.error, sizeof(_status.error), "storage_mount_failed");
        portEXIT_CRITICAL(&_mux);
        return false;
    }

    auto& fs = StorageFs::instance().fs();
    fs.mkdir("/portal");
    if ((fs.exists(kFilePath) && !fs.remove(kFilePath)) ||
        (fs.exists(kTempPath) && !fs.remove(kTempPath))) {
        portENTER_CRITICAL(&_mux);
        snprintf(_status.error, sizeof(_status.error), "handshake_file_reset_failed");
        portEXIT_CRITICAL(&_mux);
        return false;
    }
    File temp = fs.open(kTempPath, FILE_WRITE);
    if (!temp || !writePcapGlobalHeader(temp)) {
        if (temp) temp.close();
        fs.remove(kTempPath);
        portENTER_CRITICAL(&_mux);
        snprintf(_status.error, sizeof(_status.error), "handshake_file_create_failed");
        portEXIT_CRITICAL(&_mux);
        return false;
    }
    temp.flush();
    temp.close();

    memcpy(_targetBssid, targetBssid, 6);
    _targetSsid[0] = '\0';
    _haveBeacon = false;
    _beaconLength = 0;
    _beaconTimestampMs = 0;
    _beaconChannel = 0;
    _beaconRssi = 0;
    memset(_beaconData, 0, sizeof(_beaconData));
    memset(_candidates, 0, sizeof(_candidates));
    _stopRequested = false;
    _accepting = true;
    _recoveryChecked = true;
    xQueueReset(_queue);

    portENTER_CRITICAL(&_mux);
    memset(&_status, 0, sizeof(_status));
    _status.active = true;
    _status.sessionId = sessionId;
    copyMac(_targetBssid, _status.bssid);
    _status.error[0] = '\0';
    portEXIT_CRITICAL(&_mux);

    if (xTaskCreate(taskEntry, "hs_capture", 4096, this, 1, &_task) != pdPASS) {
        _task = nullptr;
        _accepting = false;
        fs.remove(kTempPath);
        portENTER_CRITICAL(&_mux);
        _status.active = false;
        snprintf(_status.error, sizeof(_status.error), "capture_task_alloc_failed");
        portEXIT_CRITICAL(&_mux);
        return false;
    }
    NRSUITE_DEBUG_PRINTF("HSCAP: started session=%lu target=%s\n",
                         static_cast<unsigned long>(sessionId), _status.bssid);
    return true;
}

void RemoteHandshakeCapture::stop() {
    _accepting = false;
    _stopRequested = true;
    if (_task) {
        if (_exited) {
            if (xSemaphoreTake(_exited, pdMS_TO_TICKS(5000)) != pdTRUE) {
                NRSUITE_DEBUG_PRINTLN("HSCAP: worker stop timed out");
                portENTER_CRITICAL(&_mux);
                snprintf(_status.error, sizeof(_status.error),
                         "capture_task_stop_timeout");
                portEXIT_CRITICAL(&_mux);
                return;
            }
        }
        // The worker never deletes itself; this is the single owner.
        vTaskDelete(_task);
        _task = nullptr;
    }
    portENTER_CRITICAL(&_mux);
    _status.active = false;
    portEXIT_CRITICAL(&_mux);
}

void RemoteHandshakeCapture::clear() {
    stop();
    StorageGuard guard;
    if (!guard.locked()) return;
    StorageLease lease(false);
    if (!lease.held()) return;
    StorageFs::instance().fs().remove(kFilePath);
    StorageFs::instance().fs().remove(kTempPath);
    portENTER_CRITICAL(&_mux);
    memset(&_status, 0, sizeof(_status));
    _recoveryChecked = true;
    portEXIT_CRITICAL(&_mux);
}

void RemoteHandshakeCapture::recoverSavedFile() {
    if (_task || _recoveryChecked) return;
    _recoveryChecked = true;
    StorageGuard guard;
    if (!guard.locked()) return;
    StorageLease lease(false);
    if (!lease.held()) return;
    auto& fs = StorageFs::instance().fs();
    if (!fs.exists(kFilePath)) return;
    File file = fs.open(kFilePath, FILE_READ);
    if (!file || file.isDirectory()) {
        if (file) file.close();
        return;
    }
    uint8_t header[8] = {};
    const size_t got = file.read(header, sizeof(header));
    const size_t size = file.size();
    file.close();
    const uint32_t magic =
        static_cast<uint32_t>(header[0]) |
        (static_cast<uint32_t>(header[1]) << 8) |
        (static_cast<uint32_t>(header[2]) << 16) |
        (static_cast<uint32_t>(header[3]) << 24);
    if (got != sizeof(header) || size <= 24 || magic != PCAP_MAGIC) return;

    portENTER_CRITICAL(&_mux);
    _status.active = false;
    _status.handshakeReady = true;
    _status.fileSize = static_cast<uint32_t>(size);
    _status.sessionId = 0;
    snprintf(_status.error, sizeof(_status.error), "recovered_previous_capture");
    portEXIT_CRITICAL(&_mux);
    NRSUITE_DEBUG_PRINTF("HSCAP: recovered previous file size=%lu\n",
                         static_cast<unsigned long>(size));
}

void RemoteHandshakeCapture::submitFrame(const CapturedFrame& frame) {
    if (!_accepting || !_queue) return;
    if (xQueueSend(_queue, &frame, 0) != pdTRUE) {
        portENTER_CRITICAL(&_mux);
        ++_status.dropped;
        portEXIT_CRITICAL(&_mux);
    }
}

RemoteHandshakeStatus RemoteHandshakeCapture::status() const {
    RemoteHandshakeStatus copy;
    portENTER_CRITICAL(&_mux);
    copy = _status;
    portEXIT_CRITICAL(&_mux);
    return copy;
}

bool RemoteHandshakeCapture::readFileChunk(size_t offset, size_t limit,
                                           uint8_t* out, size_t& outLength,
                                           size_t& totalSize) const {
    outLength = 0;
    totalSize = 0;
    if (!out || limit == 0) return false;

    StorageGuard guard;
    if (!guard.locked()) return false;
    StorageLease lease(false);
    if (!lease.held()) return false;
    auto& fs = StorageFs::instance().fs();
    if (!fs.exists(kFilePath)) return false;
    File file = fs.open(kFilePath, FILE_READ);
    if (!file || file.isDirectory()) {
        if (file) file.close();
        return false;
    }
    totalSize = file.size();
    if (offset > totalSize) offset = totalSize;
    if (!file.seek(offset)) {
        file.close();
        return false;
    }
    const size_t remaining = totalSize - offset;
    const size_t toRead = std::min(limit, remaining);
    outLength = file.read(out, toRead);
    file.close();
    return true;
}

void RemoteHandshakeCapture::taskEntry(void* arg) {
    static_cast<RemoteHandshakeCapture*>(arg)->taskLoop();
}

void RemoteHandshakeCapture::taskLoop() {
    for (;;) {
        CapturedFrame frame;
        if (xQueueReceive(_queue, &frame, pdMS_TO_TICKS(200)) == pdTRUE) {
            handleFrame(frame);
        }
        if (_stopRequested) {
            while (xQueueReceive(_queue, &frame, 0) == pdTRUE) {
                handleFrame(frame);
            }
            break;
        }
    }
    finishTask();
    if (_exited) xSemaphoreGive(_exited);
    // The owner (stop()) is the only code allowed to call vTaskDelete().
    vTaskSuspend(NULL);
}

void RemoteHandshakeCapture::finishTask() {
    const RemoteHandshakeStatus snapshot = status();
    if (!snapshot.handshakeReady) {
        StorageGuard guard;
        if (guard.locked()) {
            StorageLease lease(false);
            if (lease.held()) {
                StorageFs::instance().fs().remove(kTempPath);
            }
        }
    }
    portENTER_CRITICAL(&_mux);
    _status.active = false;
    if (!_status.handshakeReady) {
        snprintf(_status.error, sizeof(_status.error), "no_m1_m2_captured");
    }
    portEXIT_CRITICAL(&_mux);
    NRSUITE_DEBUG_PRINTF("HSCAP: stopped ready=%s file=%lu bytes\n",
                         snapshot.handshakeReady ? "yes" : "no",
                         static_cast<unsigned long>(snapshot.fileSize));
}

void RemoteHandshakeCapture::handleFrame(const CapturedFrame& frame) {
    portENTER_CRITICAL(&_mux);
    ++_status.framesSeen;
    portEXIT_CRITICAL(&_mux);

    uint8_t beaconBssid[6] = {};
    char ssid[33] = {};
    if (isTargetBeacon(frame, beaconBssid, ssid)) {
        handleBeacon(frame);
        return;
    }
    const ParsedEapol parsed = parseEapol(frame);
    if (parsed.kind == ParsedEapol::Kind::None) return;
    handleEapol(frame, parsed);
}

void RemoteHandshakeCapture::handleBeacon(const CapturedFrame& frame) {
    if (_haveBeacon) return;
    _beaconLength = frame.cap_len;
    _beaconTimestampMs = frame.timestampMs;
    _beaconChannel = frame.channel;
    _beaconRssi = frame.rssi;
    memcpy(_beaconData, frame.data, frame.cap_len);

    uint8_t bssid[6] = {};
    char ssid[33] = {};
    if (isTargetBeacon(frame, bssid, ssid)) {
        _haveBeacon = true;
        snprintf(_targetSsid, sizeof(_targetSsid), "%s", ssid);
        portENTER_CRITICAL(&_mux);
        _status.beaconIncluded = true;
        snprintf(_status.ssid, sizeof(_status.ssid), "%s", ssid);
        portEXIT_CRITICAL(&_mux);
    }
}

void RemoteHandshakeCapture::handleEapol(const CapturedFrame& frame,
                                         const ParsedEapol& parsed) {
    if (!sameMac(parsed.bssid, _targetBssid)) return;

    portENTER_CRITICAL(&_mux);
    switch (parsed.kind) {
        case ParsedEapol::Kind::M1: _status.m1Seen = true; break;
        case ParsedEapol::Kind::M2: _status.m2Seen = true; break;
        case ParsedEapol::Kind::M3: _status.m3Seen = true; break;
        case ParsedEapol::Kind::M4: _status.m4Seen = true; break;
        default: break;
    }
    const bool alreadyReady = _status.handshakeReady;
    portEXIT_CRITICAL(&_mux);
    if (alreadyReady) return;

    if (parsed.kind == ParsedEapol::Kind::M1) {
        Candidate* slot = nullptr;
        for (auto& candidate : _candidates) {
            if (candidate.used && sameMac(candidate.station, parsed.station)) {
                slot = &candidate;
                break;
            }
        }
        if (!slot) {
            for (auto& candidate : _candidates) {
                if (!candidate.used) {
                    slot = &candidate;
                    break;
                }
            }
        }
        if (!slot) {
            slot = &_candidates[0];
            for (auto& candidate : _candidates) {
                if (candidate.timestampMs < slot->timestampMs) slot = &candidate;
            }
        }
        slot->used = true;
        memcpy(slot->station, parsed.station, 6);
        memcpy(slot->bssid, parsed.bssid, 6);
        slot->replayCounter = parsed.replayCounter;
        slot->timestampMs = frame.timestampMs;
        slot->channel = frame.channel;
        slot->rssi = frame.rssi;
        slot->length = frame.cap_len;
        memcpy(slot->data, frame.data, frame.cap_len);
        return;
    }

    if (parsed.kind != ParsedEapol::Kind::M2) return;
    for (auto& candidate : _candidates) {
        if (!candidate.used || !sameMac(candidate.station, parsed.station)) continue;
        if (candidate.replayCounter != parsed.replayCounter) continue;
        if (writeHandshake(candidate, frame)) {
            candidate.used = false;
            return;
        }
    }
}

bool RemoteHandshakeCapture::writeHandshake(const Candidate& candidate,
                                            const CapturedFrame& m2) {
    StorageGuard guard;
    if (!guard.locked()) return false;
    StorageLease lease(true);
    if (!lease.held()) return false;
    auto& fs = StorageFs::instance().fs();
    File file = fs.open(kTempPath, FILE_APPEND);
    if (!file) {
        portENTER_CRITICAL(&_mux);
        snprintf(_status.error, sizeof(_status.error), "handshake_file_open_failed");
        portEXIT_CRITICAL(&_mux);
        return false;
    }

    bool ok = true;
    if (_haveBeacon) {
        CapturedFrame beacon = {};
        beacon.cap_len = _beaconLength;
        beacon.orig_len = _beaconLength;
        memcpy(beacon.data, _beaconData, _beaconLength);
        beacon.channel = _beaconChannel;
        beacon.rssi = _beaconRssi;
        beacon.timestampMs = _beaconTimestampMs;
        ok = writePcapPacket(file, beacon);
    }
    if (ok) {
        CapturedFrame m1 = {};
        m1.cap_len = candidate.length;
        m1.orig_len = candidate.length;
        m1.channel = candidate.channel;
        m1.rssi = candidate.rssi;
        m1.timestampMs = candidate.timestampMs;
        memcpy(m1.data, candidate.data, candidate.length);
        ok = writePcapPacket(file, m1) && writePcapPacket(file, m2);
    }
    file.flush();
    const uint32_t size = file.size();
    file.close();
    if (!ok) {
        portENTER_CRITICAL(&_mux);
        snprintf(_status.error, sizeof(_status.error), "handshake_file_write_failed");
        portEXIT_CRITICAL(&_mux);
        return false;
    }
    if (!fs.rename(kTempPath, kFilePath)) {
        portENTER_CRITICAL(&_mux);
        snprintf(_status.error, sizeof(_status.error), "handshake_file_commit_failed");
        portEXIT_CRITICAL(&_mux);
        return false;
    }

    char station[18] = {};
    copyMac(candidate.station, station);
    portENTER_CRITICAL(&_mux);
    _status.handshakeReady = true;
    _status.fileSize = size;
    snprintf(_status.station, sizeof(_status.station), "%s", station);
    _status.error[0] = '\0';
    portEXIT_CRITICAL(&_mux);
    // Keep accepting frames so the status UI can report M3/M4 milestones
    // after the M1/M2 file has already been committed. No further file write
    // occurs once handshakeReady is set.
    NRSUITE_DEBUG_PRINTF("HSCAP: committed beacon+M1+M2 size=%lu station=%s\n",
                         static_cast<unsigned long>(size), station);
    return true;
}

RemoteHandshakeCapture::ParsedEapol RemoteHandshakeCapture::parseEapol(
    const CapturedFrame& frame) const {
    ParsedEapol result;
    if (frame.cap_len < 24) return result;
    const uint8_t* data = frame.data;
    const uint8_t fc0 = data[0];
    if (((fc0 >> 2) & 0x03) != 2) return result;

    const uint8_t fc1 = data[1];
    const bool toDs = (fc1 & 0x01) != 0;
    const bool fromDs = (fc1 & 0x02) != 0;
    size_t headerLength = (toDs && fromDs) ? 30 : 24;
    const uint8_t subtype = (fc0 >> 4) & 0x0F;
    if (subtype >= 8 && subtype <= 11) headerLength += 2;
    if (frame.cap_len < headerLength + 8) return result;

    const size_t llcBase = headerLength;
    const size_t searchEnd = std::min<size_t>(llcBase + 24, frame.cap_len - 1);
    size_t eapolStart = 0;
    bool found = false;
    for (size_t i = llcBase; i < searchEnd; ++i) {
        if (data[i] == 0xAA && data[i + 1] == 0xAA && data[i + 2] == 0x03 &&
            data[i + 6] == 0x88 && data[i + 7] == 0x8E) {
            eapolStart = i + 8;
            found = true;
            break;
        }
    }
    if (!found || frame.cap_len < eapolStart + 99) return result;

    if (data[eapolStart + 1] != 3 || data[eapolStart + 4] != 2) return result;
    const uint16_t keyInfo =
        (static_cast<uint16_t>(data[eapolStart + 5]) << 8) |
        static_cast<uint16_t>(data[eapolStart + 6]);
    const bool pairwise = (keyInfo & (1u << 3)) != 0;
    const bool ack = (keyInfo & (1u << 7)) != 0;
    const bool mic = (keyInfo & (1u << 8)) != 0;
    const bool secure = (keyInfo & (1u << 9)) != 0;
    const bool error = (keyInfo & (1u << 10)) != 0;
    if (!pairwise || error) return result;

    const uint8_t* addr1 = data + 4;
    const uint8_t* addr2 = data + 10;
    const uint8_t* addr3 = data + 16;
    uint64_t replay = 0;
    for (size_t i = 0; i < 8; ++i) {
        replay |= static_cast<uint64_t>(data[eapolStart + 9 + i]) << (i * 8);
    }

    if (ack && !mic && !secure) {
        result.kind = ParsedEapol::Kind::M1;
        result.station[0] = addr1[0]; result.station[1] = addr1[1];
        result.station[2] = addr1[2]; result.station[3] = addr1[3];
        result.station[4] = addr1[4]; result.station[5] = addr1[5];
        const uint8_t* bssid = memcmp(addr2, addr3, 6) == 0 ? addr2 : addr3;
        memcpy(result.bssid, bssid, 6);
        result.replayCounter = replay;
        return result;
    }
    if (!ack && mic && !secure) {
        result.kind = ParsedEapol::Kind::M2;
        result.station[0] = addr2[0]; result.station[1] = addr2[1];
        result.station[2] = addr2[2]; result.station[3] = addr2[3];
        result.station[4] = addr2[4]; result.station[5] = addr2[5];
        const uint8_t* bssid = memcmp(addr1, addr3, 6) == 0 ? addr1 : addr3;
        memcpy(result.bssid, bssid, 6);
        result.replayCounter = replay;
        return result;
    }
    if (ack && mic && secure) {
        result.kind = ParsedEapol::Kind::M3;
        result.replayCounter = replay;
        memcpy(result.bssid, addr2, 6);
        memcpy(result.station, addr1, 6);
        return result;
    }
    if (!ack && mic && secure) {
        result.kind = ParsedEapol::Kind::M4;
        result.replayCounter = replay;
        memcpy(result.bssid, addr1, 6);
        memcpy(result.station, addr2, 6);
        return result;
    }
    return result;
}

bool RemoteHandshakeCapture::isTargetBeacon(const CapturedFrame& frame,
                                            uint8_t bssidOut[6],
                                            char ssidOut[33]) const {
    if (frame.cap_len < 36 || !bssidOut || !ssidOut) return false;
    const uint8_t fc0 = frame.data[0];
    if (((fc0 >> 2) & 0x03) != 0) return false;
    if (((fc0 >> 4) & 0x0F) != 8) return false;
    memcpy(bssidOut, frame.data + 16, 6);
    if (!sameMac(bssidOut, _targetBssid)) return false;
    ssidOut[0] = '\0';
    parseSsidIe(frame.data + 36, frame.cap_len - 36, ssidOut);
    return true;
}
#endif  // NRSUITE_ENABLE_REMOTE_CAPTURE
