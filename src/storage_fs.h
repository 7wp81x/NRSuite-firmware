// storage_fs.h
#pragma once

#include <Arduino.h>
#include <FS.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <memory>

#if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
#include <vfs_api.h>
#include <wear_levelling.h>
#endif

/**
 * Serialized owner for the shared portal/MSC filesystem.
 *
 * On S2/S3 this is the FAT partition labelled msc_ffat. On the remaining
 * portal-capable targets it is the LittleFS portal partition. Keeping the
 * mount state and mutex here prevents mass-storage/file helpers from
 * unmounting or formatting the volume while PortalManager or the remote
 * handshake capture still has it open.
 *
 * begin()/end() are reference-counted leases. The backing VFS is mounted only
 * while at least one caller holds a lease. A failed unmount leaves the lease
 * intact and reports the exact native error instead of pretending the volume
 * is gone.
 */
class StorageFs {
public:
    enum class State : uint8_t {
        Unmounted,
        Mounting,
        Mounted,
        Unmounting,
    };

    static StorageFs& instance();

    /** Acquire a storage lease, mounting the volume on first use. */
    bool begin(bool formatOnFail = true);
    /** Release a storage lease; the final release unmounts the volume. */
    bool end();
    bool mounted() const;
    uint16_t users() const;
    fs::FS& fs();
    size_t totalBytes();
    size_t usedBytes();

    /** Unmount for raw block-device use. Fails while any lease is held. */
    bool unmountForRaw();

    bool lock(TickType_t timeout = portMAX_DELAY);
    void unlock();

    const char* basePath() const;
    const char* partitionLabel() const;
    const char* stateName() const;
    const char* lastError() const;
    int lastNativeError() const;

private:
    StorageFs();
    StorageFs(const StorageFs&) = delete;
    StorageFs& operator=(const StorageFs&) = delete;

    SemaphoreHandle_t _mutex = nullptr;
    volatile bool _mounted = false;
    volatile uint16_t _users = 0;
    volatile State _state = State::Unmounted;
    int _lastNativeError = 0;
    char _lastError[56] = {};

#if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
    std::unique_ptr<fs::FS> _fatFs;
    VFSImpl* _vfsImpl = nullptr;
    wl_handle_t _wlHandle = WL_INVALID_HANDLE;
#endif

    void ensureMutex();
    bool mountLocked(bool formatOnFail);
    bool unmountLocked();
    void setLastError(const char* error, int nativeError = 0);
};

/** RAII lock for filesystem operations. */
class StorageGuard {
public:
    explicit StorageGuard(TickType_t timeout = portMAX_DELAY)
        : _owner(&StorageFs::instance()), _locked(false) {
        _locked = _owner->lock(timeout);
    }
    ~StorageGuard() {
        if (_locked) _owner->unlock();
    }
    StorageGuard(const StorageGuard&) = delete;
    StorageGuard& operator=(const StorageGuard&) = delete;

    bool locked() const { return _locked; }

private:
    StorageFs* _owner;
    bool _locked;
};

/** RAII storage lease for short-lived file operations. */
class StorageLease {
public:
    explicit StorageLease(bool formatOnFail = true)
        : _owner(&StorageFs::instance()), _held(_owner->begin(formatOnFail)) {}
    ~StorageLease() {
        if (_held) _owner->end();
    }
    StorageLease(const StorageLease&) = delete;
    StorageLease& operator=(const StorageLease&) = delete;

    bool held() const { return _held; }

private:
    StorageFs* _owner;
    bool _held;
};
