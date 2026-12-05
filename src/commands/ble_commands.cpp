#ifdef ENABLE_BLE_HID

#include "commands/ble_commands.h"

#include <Arduino.h>
#include <ArduinoJson.h>
#include <esp_heap_caps.h>
#include <mbedtls/base64.h>

#include <cstdio>
#include <cstring>

#include "app/AppContext.h"
#include "app/BleDiagnostics.h"
#include "ble_hid.h"
#include "ble_pin_bruteforce.h"
#include "ble_profile.h"
#include "ble_scanner.h"
#include "mesh.h"
#include "pin_bruteforce.h"
#include "protocol/Response.h"

bool handleBleScanStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.app.mesh.stop();
        if (BleHid::isAdvertising() || BleHid::isConnected()) {
            context.proto.sendResp(id, false, "stop BLE HID before starting BLE scan");
        } else if (context.app.bleProfile->active()) {
            context.proto.sendResp(id, false, "stop BLE profile before starting BLE scan");
        } else {
            bool active = doc["args"]["active"] | true;
            uint16_t interval = doc["args"]["interval_ms"] | 100;
            uint16_t window = doc["args"]["window_ms"] | 99;
            uint32_t minEmit = doc["args"]["min_emit_ms"] | 1000;
            bool ok = context.app.bleScanner->start(active, interval, window, minEmit);
            context.proto.sendResp(id, ok, ok ? "ble scan started" : "failed to start ble scan");
        }
    
    return true;
}

bool handleBleScanStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.app.bleScanner->stop();
        context.proto.sendResp(id, true, "ble scan stopped");
    
    return true;
}

bool handleBleProfileStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.app.mesh.stop();
        const char* address = doc["args"]["address"] | "";
        uint8_t addressType = doc["args"]["address_type"] | 0;
        if (BleHid::isAdvertising() || BleHid::isConnected()) {
            context.proto.sendResp(id, false, "stop BLE HID before starting BLE profile");
        } else if (context.app.bleScanner->active()) {
            context.proto.sendResp(id, false, "stop BLE scan before starting BLE profile");
        } else {
            bool ok = context.app.bleProfile->start(address, addressType);
            context.proto.sendResp(id, ok, ok ? "ble profile started" : "failed to start ble profile");
        }
    
    return true;
}

bool handleBleProfileStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.app.bleProfile->stop();
        context.proto.sendResp(id, true, "ble profile stopping");
    
    return true;
}

bool handleBleStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.app.mesh.stop();
        if (blePinBruteforce.active()) {
            context.proto.sendResp(id, false, "stop BLE PIN bruteforce before starting BLE HID");
        } else if (context.app.bleScanner->active()) {
            context.proto.sendResp(id, false, "stop BLE scan before starting BLE HID");
        } else if (context.app.bleProfile->active()) {
            context.proto.sendResp(id, false, "stop BLE profile before starting BLE HID");
        } else {
            // NimBLE + HID needs roughly 65-70 KB on C3-class targets. Starting
            // with less has been observed to exhaust the heap and reset the
            // USB device. Refuse before allocation instead of crashing.
            #ifdef NRSUITE_BLE_HID_MIN_FREE_HEAP_BYTES
            constexpr uint32_t BLE_HID_MIN_FREE_HEAP = NRSUITE_BLE_HID_MIN_FREE_HEAP_BYTES;
            #else
            constexpr uint32_t BLE_HID_MIN_FREE_HEAP = 90 * 1024;
            #endif
            #ifdef NRSUITE_BLE_HID_MIN_LARGEST_BLOCK_BYTES
            constexpr uint32_t BLE_HID_MIN_LARGEST_BLOCK = NRSUITE_BLE_HID_MIN_LARGEST_BLOCK_BYTES;
            #else
            constexpr uint32_t BLE_HID_MIN_LARGEST_BLOCK = 48 * 1024;
            #endif
            #ifdef NRSUITE_BLE_HEAP_DIAGNOSTIC
            sendBleHeapDiagnostic(context.proto, "ble_start_before_guard");
            #endif
            const uint32_t freeHeap = ESP.getFreeHeap();
            const uint32_t largestBlock = ESP.getMaxAllocHeap();
            if (!BleHid::isInitialized() &&
                (freeHeap < BLE_HID_MIN_FREE_HEAP ||
                 largestBlock < BLE_HID_MIN_LARGEST_BLOCK)) {
                char message[96];
                snprintf(
                    message,
                    sizeof(message),
                    "insufficient heap for BLE HID (free=%lu largest=%lu)",
                    static_cast<unsigned long>(freeHeap),
                    static_cast<unsigned long>(largestBlock));
                JsonDocument resp;
                resp["ok"] = false;
                resp["error"] = "insufficient_heap_for_ble_hid";
                resp["msg"] = message;
                resp["heap"] = freeHeap;
                resp["heap_max_alloc"] = largestBlock;
                resp["required_heap"] = BLE_HID_MIN_FREE_HEAP;
                resp["required_largest_block"] = BLE_HID_MIN_LARGEST_BLOCK;
                resp["transport"] = context.proto.activeTransportName();
                String json;
                serializeJson(resp, json);
                context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
                return true;
            }
            #ifdef NRSUITE_BLE_HEAP_DIAGNOSTIC
            sendBleHeapDiagnostic(context.proto, "ble_start_before_radio_idle");
            #endif
            context.radioIdle();
            #ifdef NRSUITE_BLE_HEAP_DIAGNOSTIC
            sendBleHeapDiagnostic(context.proto, "ble_start_after_radio_idle");
            sendBleHeapDiagnostic(context.proto, "ble_start_before_begin");
            #endif
            const char* name = doc["args"]["name"] | "NRSuite_Keyboard";
            BleHid::begin(String(name));
            #ifdef NRSUITE_BLE_HEAP_DIAGNOSTIC
            sendBleHeapDiagnostic(context.proto, "ble_start_after_begin");
            #endif
            context.proto.sendResp(id, true, "ble started");
        }
    
    return true;
}

bool handleBleStatusCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        JsonDocument resp;
        resp["ok"]          = true; 
        resp["connected"]   = BleHid::isConnected();
        resp["linked"]      = BleHid::isLinkConnected();
        resp["active"]      = BleHid::isSessionActive();
        resp["advertising"] = BleHid::isAdvertising();   // ← NEW
        resp["peer"]        = BleHid::peerAddress();
        String json; serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handleBleStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        #ifdef NRSUITE_BLE_HEAP_DIAGNOSTIC
        sendBleHeapDiagnostic(context.proto, "ble_stop_before_end");
        #endif
        BleHid::end();
        #ifdef NRSUITE_BLE_HEAP_DIAGNOSTIC
        sendBleHeapDiagnostic(context.proto, "ble_stop_after_end");
        #endif
        blePinBruteforce.onBleEnded();
        context.proto.sendResp(id, true, "ble stopped");
    
    return true;
}

bool handleBleRunScriptCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        const char* script = doc["args"]["script"] | "";
        if (script[0] == '\0') {
            context.proto.sendResp(id, false, "missing script");
        } else if (!BleHid::isConnected()) {
            context.proto.sendResp(id, false, "not paired");
        } else {
            int lines = BleHid::runScript(String(script));
            JsonDocument resp;
            resp["ok"]    = true;
            resp["lines"] = lines;
            String json; serializeJson(resp, json);
            context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
        }
    
    return true;
}

bool handleBleStopScriptCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        BleHid::stop();
        context.proto.sendResp(id, true, "script stopped");
    
    return true;
}

bool handleBleKeyDownCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        const char* key = doc["args"]["key"] | "";
        if (key[0] == '\0' || !BleHid::isConnected()) {
            context.proto.sendResp(id, false, key[0] == '\0' ? "missing key" : "not paired");
        } else {
            BleHid::keyDown(String(key));
            context.proto.sendResp(id, true);
        }
    
    return true;
}

bool handleBleKeyUpCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        const char* key = doc["args"]["key"] | "";
        if (key[0] == '\0' || !BleHid::isConnected()) {
            context.proto.sendResp(id, false, key[0] == '\0' ? "missing key" : "not paired");
        } else {
            BleHid::keyUp(String(key));
            context.proto.sendResp(id, true);
        }
    
    return true;
}

bool handleBleKeyTapCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        const char* key = doc["args"]["key"] | "";
        if (key[0] == '\0' || !BleHid::isConnected()) {
            context.proto.sendResp(id, false, key[0] == '\0' ? "missing key" : "not paired");
        } else {
            BleHid::tapKey(String(key));
            context.proto.sendResp(id, true);
        }
    
    return true;
}

bool handleBleTypeTextCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        const char* text = doc["args"]["text"] | "";
        if (!BleHid::isConnected()) {
            context.proto.sendResp(id, false, "not paired");
        } else {
            size_t written = BleHid::typeText(String(text));
            if (written == 0 && text[0] != '\0') {
                context.proto.sendResp(id, false, "no supported characters");
            } else {
                context.proto.sendResp(id, true);
            }
        }
    
    return true;
}

bool handleBleMouseMoveCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        if (!BleHid::isConnected()) {
            context.proto.sendResp(id, false, "not paired");
        } else {
            int dx = doc["args"]["dx"] | 0;
            int dy = doc["args"]["dy"] | 0;
            BleHid::mouseMove(dx, dy);
            context.proto.sendResp(id, true);
        }
    
    return true;
}

bool handleBleMouseScrollCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        if (!BleHid::isConnected()) {
            context.proto.sendResp(id, false, "not paired");
        } else {
            int wheel = doc["args"]["wheel"] | 0;
            BleHid::mouseScroll(wheel);
            context.proto.sendResp(id, true);
        }
    
    return true;
}

bool handleBleMouseButtonCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        const char* button = doc["args"]["button"] | "";
        bool down = doc["args"]["down"] | false;
        if (button[0] == '\0' || !BleHid::isConnected()) {
            context.proto.sendResp(id, false, button[0] == '\0' ? "missing button" : "not paired");
        } else {
            BleHid::mouseButton(String(button), down);
            context.proto.sendResp(id, true);
        }
    
    return true;
}

bool handleBleMouseReleaseCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        if (!BleHid::isConnected()) {
            context.proto.sendResp(id, false, "not paired");
        } else {
            BleHid::mouseReleaseAll();
            context.proto.sendResp(id, true);
        }
    
    return true;
}

bool handleBleReleaseAllCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        BleHid::releaseAll();
        context.proto.sendResp(id, true);
    
    return true;
}

bool handleBlePinAdvertiseStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        if (context.app.bleScanner->active()) {
            context.proto.sendResp(id, false, "stop BLE scan before starting BLE PIN");
        } else if (context.app.bleProfile->active()) {
            context.proto.sendResp(id, false, "stop BLE profile before starting BLE PIN");
        } else {
            context.radioIdle();
            String error;
            bool ok = blePinBruteforce.advertiseStart(doc["args"], error);
            context.proto.sendResp(id, ok, ok ? "ble pin advertising started" : error.c_str());
        }
    
    return true;
}

bool handleBlePinAdvertiseStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        String error;
        bool ok = blePinBruteforce.advertiseStop(error);
        context.proto.sendResp(id, ok, ok ? "ble pin advertising stopped" : error.c_str());
    
    return true;
}

bool handleBlePinStartCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        String error;
        bool ok = blePinBruteforce.start(doc["args"], error);
        context.proto.sendResp(id, ok, ok ? "ble pin started" : error.c_str());
    
    return true;
}

bool handleBlePinPauseCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        String error;
        bool ok = blePinBruteforce.pause(error);
        context.proto.sendResp(id, ok, ok ? "ble pin paused" : error.c_str());
    
    return true;
}

bool handleBlePinResumeCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        String error;
        bool ok = blePinBruteforce.resume(error);
        context.proto.sendResp(id, ok, ok ? "ble pin resumed" : error.c_str());
    
    return true;
}

bool handleBlePinStopCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        String error;
        bool ok = blePinBruteforce.stop(error);
        context.proto.sendResp(id, ok, ok ? "ble pin stopped" : error.c_str());
    
    return true;
}

bool handleBlePinNextCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        String error;
        bool ok = blePinBruteforce.nextAttempt(error);
        context.proto.sendResp(id, ok, ok ? "ble pin skipped" : error.c_str());
    
    return true;
}

bool handleBlePinPrevCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        String error;
        bool ok = blePinBruteforce.previousAttempt(error);
        context.proto.sendResp(id, ok, ok ? "ble pin moved back" : error.c_str());
    
    return true;
}

bool handleBlePinClearCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        bool clearWordlist = doc["args"]["wordlist"] | false;
        String error;
        bool ok = blePinBruteforce.clear(clearWordlist, error);
        context.proto.sendResp(id, ok, ok ? "ble pin cleared" : error.c_str());
    
    return true;
}

bool handleBlePinStatusCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        JsonDocument resp;
        resp["ok"] = true;
        blePinBruteforce.status(resp);
        String json;
        serializeJson(resp, json);
        context.proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
    
    return true;
}

bool handleBlePinForgetBondCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        String error;
        bool ok = blePinBruteforce.forgetBond(error);
        context.proto.sendResp(id, ok, ok ? "ble pin bond cleared" : error.c_str());
    
    return true;
}

bool handleBlePinDisconnectCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        String error;
        bool ok = blePinBruteforce.disconnectPeer(error);
        context.proto.sendResp(id, ok, ok ? "ble pin disconnect requested" : error.c_str());
    
    return true;
}

bool handleBlePinWordlistResetCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        String error;
        bool ok = pinBruteforce.beginWordlistUpload(error);
        context.proto.sendResp(id, ok, ok ? "ble pin wordlist upload ready" : error.c_str());
    
    return true;
}

bool handleBlePinWordlistChunkCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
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
        context.proto.sendResp(id, ok, ok ? (last ? "ble pin wordlist saved" : "chunk ok") : error.c_str());
    
    return true;
}

#endif  // ENABLE_BLE_HID
