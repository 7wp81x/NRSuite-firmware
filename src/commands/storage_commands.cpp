#include "commands/storage_commands.h"

#include <Arduino.h>
#include <ArduinoJson.h>
#include <Preferences.h>
#include <esp_heap_caps.h>
#include <esp_system.h>
#include <mbedtls/base64.h>

#include <cstdio>
#include <cstring>

#include "FileUpload.h"
#include "UsbHID.h"
#include "app/AppContext.h"
#include "mass_storage.h"
#include "pin_bruteforce.h"
#include "protocol/Response.h"

#if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
#define MSC_SUPPORTED 1
#define HID_SUPPORTED 1
#else
#define MSC_SUPPORTED 0
#define HID_SUPPORTED 0
#endif

#if defined(CONFIG_IDF_TARGET_ESP32S2) && !defined(LED_PIN)
#define LED_PIN 17
#endif

bool handleStartMscCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        #if defined(CONFIG_IDF_TARGET_ESP32S2) || defined(CONFIG_IDF_TARGET_ESP32S3)
            context.proto.sendResp(id, true, "rebooting into mass storage mode");
            delay(100);
            Preferences prefs;
            prefs.begin("boot", false);
            prefs.putBool("msc_mode", true);
            prefs.end();
            context.proto.sendResp(id, true, "rebooting into mass storage mode");
            delay(100);
            esp_restart();
        #else
            context.proto.sendResp(id, false, "mass storage not supported on this chip");
        #endif
    
    return true;
}

bool handleMscListCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        #if MSC_SUPPORTED
            String listing;
            if (!MassStorage::listFiles(listing)) {
                context.proto.sendResp(id, false, "failed to list files");
            } else {
                uint64_t total = 0, used = 0, free = 0;
                MassStorage::getSpace(total, used, free);

                JsonDocument resp;
                resp["ok"] = true;

                // Parse "name\tsize\n..." into a files array so the client
                // doesn't have to do its own string parsing.
                JsonArray files = resp["files"].to<JsonArray>();
                int start = 0;
                while (start < listing.length()) {
                    int lineEnd = listing.indexOf('\n', start);
                    if (lineEnd == -1) break;
                    String line = listing.substring(start, lineEnd);
                    int tab = line.indexOf('\t');
                    if (tab != -1) {
                        JsonObject f = files.add<JsonObject>();
                        f["name"] = line.substring(0, tab);
                        f["size"] = line.substring(tab + 1).toInt();
                    }
                    start = lineEnd + 1;
                }

                resp["total"] = total;
                resp["used"]  = used;
                resp["free"]  = free;

                String json; serializeJson(resp, json);
                context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
            }
        #else
            context.proto.sendResp(id, false, "storage not supported on this chip");
        #endif
    
    return true;
}

bool handleMscReadCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        #if MSC_SUPPORTED
            const char* path = doc["args"]["path"] | "";
            if (path[0] == '\0') {
                context.proto.sendResp(id, false, "missing path");
            } else {
                const bool chunked = !doc["args"]["offset"].isNull() ||
                                     !doc["args"]["length"].isNull() ||
                                     !doc["args"]["limit"].isNull();
                if (chunked) {
                    size_t offset = doc["args"]["offset"] | 0;
                    size_t limit  = doc["args"]["length"] | (doc["args"]["limit"] | 0);
                    if (limit == 0) limit = 512;
                    if (limit > 768) limit = 768;

                    String content;
                    size_t total = 0;
                    bool eof = false;
                    if (!MassStorage::readFileChunk(path, offset, limit, content, total, eof)) {
                        context.proto.sendResp(id, false, "failed to read file chunk");
                    } else {
                        JsonDocument resp;
                        resp["ok"]      = true;
                        resp["path"]    = path;
                        resp["content"] = content;
                        resp["size"]    = content.length();
                        resp["offset"]  = offset;
                        resp["total"]   = total;
                        resp["eof"]     = eof;
                        String json; serializeJson(resp, json);
                        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
                    }
                } else {
                    String content;
                    if (!MassStorage::readFile(path, content)) {
                        context.proto.sendResp(id, false, "failed to read file");
                    } else {
                        JsonDocument resp;
                        resp["ok"]      = true;
                        resp["path"]    = path;
                        resp["content"] = content;
                        resp["size"]    = content.length();
                        resp["offset"]  = 0;
                        resp["total"]   = content.length();
                        resp["eof"]     = true;
                        String json; serializeJson(resp, json);
                        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
                    }
                }
            }
        #else
            context.proto.sendResp(id, false, "storage not supported on this chip");
        #endif
    
    return true;
}

bool handleMscWriteCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        #if MSC_SUPPORTED
            const char* path    = doc["args"]["path"] | "";
            const char* content = doc["args"]["content"] | "";
            bool append         = doc["args"]["append"] | false;

            if (path[0] == '\0') {
                context.proto.sendResp(id, false, "missing path");
            } else if (!MassStorage::writeFile(path, String(content), append)) {
                context.proto.sendResp(id, false, "failed to write file");
            } else {
                context.proto.sendResp(id, true, append ? "appended" : "written");
            }
        #else
            context.proto.sendResp(id, false, "storage not supported on this chip");
        #endif
    
    return true;
}

bool handleMscDeleteCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        #if MSC_SUPPORTED
            const char* path = doc["args"]["path"] | "";
            if (path[0] == '\0') {
                context.proto.sendResp(id, false, "missing path");
            } else if (!MassStorage::deleteFile(path)) {
                context.proto.sendResp(id, false, "failed to delete file");
            } else {
                context.proto.sendResp(id, true, "deleted");
            }
        #else
            context.proto.sendResp(id, false, "storage not supported on this chip");
        #endif
    
    return true;
}

bool handleMscSpaceCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        #if MSC_SUPPORTED
            uint64_t total = 0, used = 0, free = 0;
            if (!MassStorage::getSpace(total, used, free)) {
                context.proto.sendResp(id, false, "failed to get space info");
            } else {
                JsonDocument resp;
                resp["ok"]    = true;
                resp["total"] = total;
                resp["used"]  = used;
                resp["free"]  = free;
                String json; serializeJson(resp, json);
                context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
            }
        #else
            context.proto.sendResp(id, false, "storage not supported on this chip");
        #endif
    
    return true;
}

bool handleMscSetupCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        #if MSC_SUPPORTED
            if (!MassStorage::setup()) {
                context.proto.sendResp(id, false, "failed to enter MSC mode");
            } else {
                context.proto.sendResp(id, true, "msc mode active");
            }
        #else
            context.proto.sendResp(id, false, "storage not supported on this chip");
        #endif
    
    return true;
}

bool handleSetFileChunkCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        #if MSC_SUPPORTED
            const char* filename = doc["args"]["filename"] | (const char*)nullptr;
            const char* b64data  = doc["args"]["data"]     | (const char*)nullptr;
            bool last            = doc["args"]["last"]     | false;

            if (!filename || !b64data) {
                context.proto.sendResp(id, false, "missing filename or data");
                return true;
            }

            size_t b64len = strlen(b64data);
            size_t outCap = ((b64len + 3) / 4) * 3 + 2;

            uint8_t* outBuf = (uint8_t*)heap_caps_malloc(outCap, MALLOC_CAP_8BIT);
            if (!outBuf) {
                context.proto.sendResp(id, false, "oom");
                return true;
            }

            size_t outLen = 0;
            int ret = mbedtls_base64_decode(outBuf, outCap, &outLen,
                                            (const unsigned char*)b64data, b64len);
            if (ret == 0) {
                bool ok = FileUpload::addChunk(filename, outBuf, outLen, last);
                if (last) {
                    context.proto.sendResp(id, ok, ok ? "file written" : "write failed or rejected extension");
                } else {
                    context.proto.sendResp(id, ok, ok ? "chunk ok" : "rejected (bad extension?)");
                }
            } else {
                context.proto.sendResp(id, false, "decode failed");
            }

            heap_caps_free(outBuf);
        #else
            context.proto.sendResp(id, false, "storage not supported on this chip");
        #endif
    
    return true;
}

bool handleStartBadusbCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        #if HID_SUPPORTED
            // Native HID boot actions are mutually exclusive. Arming BadUSB
            // disarms any waiting PIN session without touching HID state.
            pinBruteforce.disarm();
            const char* filename = doc["args"]["filename"] | (const char*)nullptr;
            bool        startMSC = doc["args"]["msc"] | false;
            if (!filename) { context.proto.sendResp(id, false, "Ducky script is missing!"); return true; }
            bool ok = UsbHID::armScript(filename, startMSC);
            context.proto.sendResp(id, ok, ok ? "Armed successfully" : "failed to arm");
            #if defined(CONFIG_IDF_TARGET_ESP32S2)
            digitalWrite(LED_PIN, HIGH);
            #endif
        #else
            context.proto.sendResp(id, false, "HID not supported on this chip");
        #endif
    
    return true;
}

bool handlePinRangeStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        #if HID_SUPPORTED
            // Native HID boot actions are mutually exclusive. Arming PIN
            // disarms any waiting BadUSB script.
            UsbHID::disarm();
        #endif
        String error;
        if (!pinBruteforce.start(doc["args"], error)) {
            context.proto.sendResp(id, false, error.c_str());
            return true;
        }
        JsonDocument resp;
        resp["ok"] = true;
        pinBruteforce.status(resp);
        String json; serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handlePinRangeStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        pinBruteforce.stop();
        JsonDocument resp;
        resp["ok"] = true;
        pinBruteforce.status(resp);
        String json; serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handlePinRangeClearCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        bool clearWordlist = doc["args"]["wordlist"] | false;
        String error;
        pinBruteforce.clear(clearWordlist, error);
        JsonDocument resp;
        resp["ok"] = true;
        pinBruteforce.status(resp);
        String json; serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handlePinRangeStatusCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        JsonDocument resp;
        resp["ok"] = true;
        pinBruteforce.status(resp);
        String json; serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handlePinWordlistResetCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        String error;
        bool ok = pinBruteforce.beginWordlistUpload(error);
        context.proto.sendResp(id, ok, ok ? "wordlist upload ready" : error.c_str());
    
    return true;
}

bool handlePinWordlistChunkCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        const char* b64data = doc["args"]["data"] | (const char*)nullptr;
        bool last = doc["args"]["last"] | false;
        uint32_t offset = doc["args"]["offset"] | 0;
        uint32_t checksum = doc["args"]["checksum"] | 0;
        if (!b64data) {
            context.proto.sendResp(id, false, "missing data");
            return true;
        }
        size_t b64len = strlen(b64data);
        size_t outCap = ((b64len + 3) / 4) * 3 + 2;
        uint8_t* outBuf = (uint8_t*)heap_caps_malloc(outCap, MALLOC_CAP_8BIT);
        if (!outBuf) {
            context.proto.sendResp(id, false, "oom");
            return true;
        }
        size_t outLen = 0;
        int ret = mbedtls_base64_decode(outBuf, outCap, &outLen,
                                        (const unsigned char*)b64data, b64len);
        String error;
        bool ok = false;
        if (ret == 0) {
            ok = pinBruteforce.addWordlistChunk(outBuf, outLen, offset, checksum, last, error);
        } else {
            error = "decode failed";
        }
        heap_caps_free(outBuf);
        context.proto.sendResp(id, ok, ok ? (last ? "wordlist saved" : "chunk ok") : error.c_str());
    
    return true;
}
