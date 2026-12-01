// storage_fs.cpp
#include "storage_fs.h"
#include "NrDebugLog.h"

#if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
    #include <esp_vfs_fat.h>
    #define NRSUITE_STORAGE_LABEL "msc_ffat"
    #define NRSUITE_STORAGE_BASE "/ffat"
    #define NRSUITE_STORAGE_IS_FFAT 1
#else
    #include <LittleFS.h>
    #define NRSUITE_STORAGE_OBJ LittleFS
    #define NRSUITE_STORAGE_LABEL "portal"
    #define NRSUITE_STORAGE_BASE "/littlefs"
    #define NRSUITE_STORAGE_IS_FFAT 0
#endif

namespace {
constexpr size_t kStorageErrorCapacity = 56;
// FatFs allocates one FF_MAX_SS-sized file buffer per max_files entry. On the
// S3, FF_MAX_SS follows the 4096-byte wear-levelling sector size, so requesting
// 10 files costs ~40 KiB of heap at mount time. The portal and remote capture
// paths only need a small number of simultaneous file handles.
constexpr uint8_t kStorageMaxOpenFiles = 4;
}

StorageFs& StorageFs::instance() {
    static StorageFs storage;
    return storage;
}

StorageFs::StorageFs() {
#if NRSUITE_STORAGE_IS_FFAT
    // Use the same Arduino VFS implementation as FFat, but own the underlying
    // esp_vfs_fat_spiflash_* mount so failures carry the real esp_err_t.
    FSImplPtr impl(new VFSImpl());
    _vfsImpl = static_cast<VFSImpl*>(impl.get());
    _fatFs.reset(new fs::FS(impl));
#endif
}

void StorageFs::ensureMutex() {
    if (!_mutex) {
        _mutex = xSemaphoreCreateRecursiveMutex();
    }
}

bool StorageFs::lock(TickType_t timeout) {
    ensureMutex();
    if (!_mutex) return false;
    return xSemaphoreTakeRecursive(_mutex, timeout) == pdTRUE;
}

void StorageFs::unlock() {
    if (_mutex) xSemaphoreGiveRecursive(_mutex);
}

void StorageFs::setLastError(const char* error, int nativeError) {
    snprintf(_lastError, sizeof(_lastError), "%s", error ? error : "unknown");
    _lastNativeError = nativeError;
}

bool StorageFs::mountLocked(bool formatOnFail) {
    if (_mounted) return true;
    if (_state == State::Mounting || _state == State::Unmounting) {
        setLastError("storage_busy");
        return false;
    }

    _state = State::Mounting;
    _lastNativeError = 0;
#if NRSUITE_STORAGE_IS_FFAT
    if (!_fatFs || !_vfsImpl) {
        _state = State::Unmounted;
        setLastError("storage_fs_unavailable");
        return false;
    }

    esp_vfs_fat_mount_config_t conf = {
        .format_if_mount_failed = formatOnFail,
        .max_files = kStorageMaxOpenFiles,
        .allocation_unit_size = CONFIG_WL_SECTOR_SIZE,
        .disk_status_check_enable = false,
        .use_one_fat = false,
    };
    auto cleanupFailedMount = [&]() {
        // Mirror the FFat wrapper's failure cleanup: a partially registered
        // VFS must not make every later mount attempt fail with invalid state.
        if (_wlHandle != WL_INVALID_HANDLE) {
            esp_vfs_fat_spiflash_unmount_rw_wl(NRSUITE_STORAGE_BASE, _wlHandle);
            _wlHandle = WL_INVALID_HANDLE;
        }
    };
    auto tryMount = [&]() -> esp_err_t {
        return esp_vfs_fat_spiflash_mount_rw_wl(
            NRSUITE_STORAGE_BASE, NRSUITE_STORAGE_LABEL, &conf, &_wlHandle);
    };

    esp_err_t err = tryMount();
    if (err != ESP_OK && formatOnFail) {
        // Some S2/S3 units leave a stale wear-levelling/VFS handle after a
        // reset. Retry once, then follow the existing format-on-failure
        // recovery contract before giving up.
        cleanupFailedMount();
        delay(75);
        err = tryMount();
    }
    const bool formatMayHelp =
        err == ESP_FAIL || err == ESP_ERR_INVALID_STATE;
    if (err != ESP_OK && formatOnFail && formatMayHelp) {
        cleanupFailedMount();
        delay(50);
        const esp_err_t formatErr = esp_vfs_fat_spiflash_format_rw_wl(
            NRSUITE_STORAGE_BASE, NRSUITE_STORAGE_LABEL);
        if (formatErr == ESP_OK) {
            delay(75);
            err = tryMount();
        } else {
            err = formatErr;
        }
    }
    if (err != ESP_OK) {
        cleanupFailedMount();
        _state = State::Unmounted;
        setLastError("mount_failed", static_cast<int>(err));
        NRSUITE_DEBUG_PRINTF("[storage] FFat mount failed err=%d formatOnFail=%s\n",
                             static_cast<int>(err), formatOnFail ? "yes" : "no");
        return false;
    }
    _vfsImpl->mountpoint(NRSUITE_STORAGE_BASE);
#else
    const bool ok = NRSUITE_STORAGE_OBJ.begin(
        formatOnFail, NRSUITE_STORAGE_BASE, 10, NRSUITE_STORAGE_LABEL);
    if (!ok) {
        _state = State::Unmounted;
        setLastError("mount_failed");
        NRSUITE_DEBUG_PRINTF("[storage] LittleFS mount failed formatOnFail=%s\n",
                             formatOnFail ? "yes" : "no");
        return false;
    }
#endif

    _mounted = true;
    _state = State::Mounted;
    setLastError("ok");
    NRSUITE_DEBUG_PRINTF("[storage] mount ok users=%u formatOnFail=%s\n",
                         static_cast<unsigned>(_users),
                         formatOnFail ? "yes" : "no");
    return true;
}

bool StorageFs::unmountLocked() {
    if (!_mounted) {
        _state = State::Unmounted;
        return true;
    }
    if (_state == State::Unmounting || _state == State::Mounting) {
        setLastError("storage_busy");
        return false;
    }

    _state = State::Unmounting;
#if NRSUITE_STORAGE_IS_FFAT
    const esp_err_t err = esp_vfs_fat_spiflash_unmount_rw_wl(
        NRSUITE_STORAGE_BASE, _wlHandle);
    if (err != ESP_OK) {
        // Keep both the FFat VFS and its lease alive. The next release can
        // retry once open files/HTTP responses have drained.
        _state = State::Mounted;
        setLastError("unmount_failed", static_cast<int>(err));
        NRSUITE_DEBUG_PRINTF("[storage] FFat unmount failed err=%d\n",
                             static_cast<int>(err));
        return false;
    }
    _wlHandle = WL_INVALID_HANDLE;
    if (_vfsImpl) _vfsImpl->mountpoint(nullptr);
#else
    NRSUITE_STORAGE_OBJ.end();
#endif

    _mounted = false;
    _state = State::Unmounted;
    setLastError("ok");
    return true;
}

bool StorageFs::begin(bool formatOnFail) {
    StorageGuard guard;
    if (!guard.locked()) return false;

    if (!_mounted && !mountLocked(formatOnFail)) {
        return false;
    }
    if (_users == UINT16_MAX) {
        setLastError("storage_lease_overflow");
        return false;
    }
    ++_users;
    return true;
}

bool StorageFs::end() {
    StorageGuard guard;
    if (!guard.locked()) return false;

    if (_users == 0) {
        // A previous final release failed to unmount. Retry it; do not report
        // success until the native VFS actually went away.
        if (!_mounted) return true;
        return unmountLocked();
    }
    if (_users > 1) {
        _users = static_cast<uint16_t>(_users - 1);
        return true;
    }

    // Last lease: only drop it after the native unmount succeeds. This keeps
    // the public mounted state, refcount, and PortalManager lease in lockstep.
    if (!unmountLocked()) return false;
    _users = 0;
    return true;
}

bool StorageFs::mounted() const {
    return _mounted;
}

uint16_t StorageFs::users() const {
    return _users;
}

bool StorageFs::unmountForRaw() {
    StorageGuard guard;
    if (!guard.locked()) return false;
    if (_users != 0) {
        setLastError("storage_busy");
        return false;
    }
    if (!_mounted) return true;
    return unmountLocked();
}

fs::FS& StorageFs::fs() {
#if NRSUITE_STORAGE_IS_FFAT
    return *_fatFs;
#else
    return NRSUITE_STORAGE_OBJ;
#endif
}

size_t StorageFs::totalBytes() {
    if (!_mounted) return 0;
#if NRSUITE_STORAGE_IS_FFAT
    uint64_t total = 0;
    uint64_t freeBytes = 0;
    if (esp_vfs_fat_info(NRSUITE_STORAGE_BASE, &total, &freeBytes) != ESP_OK) {
        return 0;
    }
    return static_cast<size_t>(total);
#else
    return NRSUITE_STORAGE_OBJ.totalBytes();
#endif
}

size_t StorageFs::usedBytes() {
    if (!_mounted) return 0;
#if NRSUITE_STORAGE_IS_FFAT
    uint64_t total = 0;
    uint64_t freeBytes = 0;
    if (esp_vfs_fat_info(NRSUITE_STORAGE_BASE, &total, &freeBytes) != ESP_OK) {
        return 0;
    }
    return static_cast<size_t>(total >= freeBytes ? total - freeBytes : 0);
#else
    return NRSUITE_STORAGE_OBJ.usedBytes();
#endif
}

const char* StorageFs::basePath() const {
    return NRSUITE_STORAGE_BASE;
}

const char* StorageFs::partitionLabel() const {
    return NRSUITE_STORAGE_LABEL;
}

const char* StorageFs::stateName() const {
    switch (_state) {
        case State::Unmounted: return "unmounted";
        case State::Mounting: return "mounting";
        case State::Mounted: return "mounted";
        case State::Unmounting: return "unmounting";
        default: return "unknown";
    }
}

const char* StorageFs::lastError() const {
    return _lastError;
}

int StorageFs::lastNativeError() const {
    return _lastNativeError;
}
