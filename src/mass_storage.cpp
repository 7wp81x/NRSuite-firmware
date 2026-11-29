#include "NrDebugLog.h"
#include "mass_storage.h"
#include "storage_fs.h"
#include "esp_partition.h"
#include "wear_levelling.h"

#if CONFIG_IDF_TARGET_ESP32S2 || CONFIG_IDF_TARGET_ESP32S3
#include <USB.h>
#include "USBMSC.h"
#endif

namespace {
#if CONFIG_IDF_TARGET_ESP32S2 || CONFIG_IDF_TARGET_ESP32S3
    USBMSC msc;
#endif
    wl_handle_t wl_handle = WL_INVALID_HANDLE;

    int32_t onWrite(uint32_t lba, uint32_t offset, uint8_t* buffer, uint32_t bufsize) {
        size_t sector_size = wl_sector_size(wl_handle);
        return (wl_write(wl_handle, (lba * sector_size) + offset, buffer, bufsize) == ESP_OK)
                ? bufsize : -1;
    }
    int32_t onRead(uint32_t lba, uint32_t offset, void* buffer, uint32_t bufsize) {
        size_t sector_size = wl_sector_size(wl_handle);
        return (wl_read(wl_handle, (lba * sector_size) + offset, buffer, bufsize) == ESP_OK)
                ? bufsize : -1;
    }
    bool onStartStop(uint8_t, bool, bool) { return true; }

    // Shared FAT label - must match the partition CSV entry name.
    constexpr const char* FAT_LABEL = "msc_ffat";
    bool mscStarted = false;

    String normalizeStoragePath(const char* path) {
        String normalized = path ? path : "";
        if (normalized.length() && normalized[0] != '/') {
            normalized = "/" + normalized;
        }
        return normalized;
    }
}

// ── MSC mode (host sees a USB drive) ────────────────────────────────────
#if CONFIG_IDF_TARGET_ESP32S2 || CONFIG_IDF_TARGET_ESP32S3
bool MassStorage::setup() {
    if (mscStarted) {
        msc.mediaPresent(true);
        return true;
    }

    // MSC owns the raw wear-levelled block device. The FAT VFS must be fully
    // unmounted first; mounting FFat and then wl_mount()-ing the same partition
    // corrupts the volume and leaves later portal mounts failing on S2/S3.
    StorageGuard guard;
    if (!guard.locked()) return false;
    // Refuse raw block access while a portal/template/capture lease is
    // active. Otherwise the FAT VFS and wl_mount() would race the same flash.
    if (!StorageFs::instance().unmountForRaw()) {
        NRSUITE_DEBUG_PRINTF("[storage] MSC raw mode unavailable: %s (%d)\n",
                             StorageFs::instance().lastError(),
                             StorageFs::instance().lastNativeError());
        return false;
    }

    const esp_partition_t* partition = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_FAT, FAT_LABEL);
    if (!partition) {
        NRSUITE_DEBUG_PRINTLN("[storage] msc_ffat partition not found");
        return false;
    }

    if (wl_mount(partition, &wl_handle) != ESP_OK) {
        NRSUITE_DEBUG_PRINTLN("[storage] wl_mount failed for MSC");
        return false;
    }

    size_t sector_size  = wl_sector_size(wl_handle);
    size_t sector_count = wl_size(wl_handle) / sector_size;

    msc.vendorID("ESP32");
    msc.productID("MassStorage");
    msc.productRevision("1.0");
    msc.onRead(onRead);
    msc.onWrite(onWrite);
    msc.onStartStop(onStartStop);
    msc.mediaPresent(true);
    msc.begin(sector_count, sector_size);

    USB.begin();
    mscStarted = true;
    return true;
}

void MassStorage::setMediaPresent(bool present) {
    msc.mediaPresent(present);
}
#endif

// ── File operations (normal firmware mode) ──────────────────────────────
bool MassStorage::writeFile(const char* path, const String& content, bool append) {
    StorageGuard guard;
    if (!guard.locked()) return false;
    StorageLease lease(true);
    if (!lease.held()) return false;

    File f = StorageFs::instance().fs().open(
        normalizeStoragePath(path).c_str(), append ? FILE_APPEND : FILE_WRITE);
    if (!f) {
        NRSUITE_DEBUG_PRINTLN("[storage] write open failed");
        return false;
    }
    const size_t written = f.print(content);
    f.close();
    return written == content.length();
}

bool MassStorage::readFile(const char* path, String& out) {
    StorageGuard guard;
    if (!guard.locked()) return false;
    StorageLease lease(false);
    if (!lease.held()) return false;

    File f = StorageFs::instance().fs().open(
        normalizeStoragePath(path).c_str(), FILE_READ);
    if (!f || f.isDirectory()) {
        if (f) f.close();
        return false;
    }

    out = "";
    out.reserve(f.size());
    while (f.available()) {
        out += (char)f.read();
    }
    f.close();
    return true;
}

bool MassStorage::readFileChunk(const char* path, size_t offset, size_t length,
                                String& out, size_t& totalSize, bool& eof) {
    out = "";
    totalSize = 0;
    eof = false;

    StorageGuard guard;
    if (!guard.locked()) return false;
    StorageLease lease(false);
    if (!lease.held()) return false;

    File f = StorageFs::instance().fs().open(
        normalizeStoragePath(path).c_str(), FILE_READ);
    if (!f || f.isDirectory()) {
        if (f) f.close();
        return false;
    }

    totalSize = f.size();
    if (offset > totalSize) offset = totalSize;
    if (!f.seek(offset)) {
        f.close();
        return false;
    }

    const size_t remaining = totalSize - offset;
    const size_t toRead = (length < remaining) ? length : remaining;
    out.reserve(toRead);

    uint8_t buf[128];
    while (out.length() < toRead) {
        size_t want = toRead - out.length();
        if (want > sizeof(buf)) want = sizeof(buf);
        size_t got = f.read(buf, want);
        if (got == 0) break;
        out.concat((const char*)buf, got);
    }

    eof = (offset + out.length()) >= totalSize;
    f.close();
    return true;
}

bool MassStorage::deleteFile(const char* path) {
    StorageGuard guard;
    if (!guard.locked()) return false;
    StorageLease lease(true);
    if (!lease.held()) return false;
    return StorageFs::instance().fs().remove(normalizeStoragePath(path).c_str());
}

bool MassStorage::listFiles(String& out) {
    StorageGuard guard;
    if (!guard.locked()) return false;
    StorageLease lease(true);
    if (!lease.held()) return false;

    out = "";
    File root = StorageFs::instance().fs().open("/");
    if (!root || !root.isDirectory()) {
        if (root) root.close();
        return false;
    }

    File entry = root.openNextFile();
    while (entry) {
        out += entry.name();
        out += "\t";
        out += String(entry.size());
        out += "\n";
        entry.close();
        entry = root.openNextFile();
    }
    root.close();
    return true;
}

bool MassStorage::getSpace(uint64_t& totalBytes, uint64_t& usedBytes, uint64_t& freeBytes) {
    StorageGuard guard;
    if (!guard.locked()) return false;
    StorageLease lease(true);
    if (!lease.held()) return false;

    totalBytes = StorageFs::instance().totalBytes();
    usedBytes  = StorageFs::instance().usedBytes();
    freeBytes  = totalBytes >= usedBytes ? totalBytes - usedBytes : 0;
    return true;
}
