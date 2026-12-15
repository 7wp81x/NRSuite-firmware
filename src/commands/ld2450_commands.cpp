#include "commands/ld2450_commands.h"

#include <Arduino.h>
#include <ArduinoJson.h>
#include <Preferences.h>

#include <cmath>

#include "app/AppContext.h"
#include "ld2450.h"
#include "protocol/Response.h"

extern Ld2450 ld2450;
extern BridgeProtocol proto;

// ── LD2450 command/event layer ────────────────────────────────────────────────
static constexpr uint32_t LD2450_BAUD = 256000;

#if defined(CONFIG_IDF_TARGET_ESP32C3) || defined(CONFIG_IDF_TARGET_ESP32C5)
static constexpr int8_t LD2450_DEFAULT_RX_PIN = 6;
static constexpr int8_t LD2450_DEFAULT_TX_PIN = 7;
#elif defined(CONFIG_IDF_TARGET_ESP32S3) || defined(CONFIG_IDF_TARGET_ESP32S2)
static constexpr int8_t LD2450_DEFAULT_RX_PIN = 16;
static constexpr int8_t LD2450_DEFAULT_TX_PIN = 17;
#else
static constexpr int8_t LD2450_DEFAULT_RX_PIN = 18;
static constexpr int8_t LD2450_DEFAULT_TX_PIN = 19;
#endif

#if defined(CONFIG_IDF_TARGET_ESP32C3)
static const int SAFE_LD2450_GPIOS[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
#elif defined(CONFIG_IDF_TARGET_ESP32C5)
static const int SAFE_LD2450_GPIOS[] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 22, 23, 24, 25, 26, 27, 28,
};
#elif defined(CONFIG_IDF_TARGET_ESP32S3)
static const int SAFE_LD2450_GPIOS[] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
    21, 38, 39, 40, 41, 42, 45, 46, 47, 48,
};
#elif defined(CONFIG_IDF_TARGET_ESP32S2)
static const int SAFE_LD2450_GPIOS[] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
    21, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 45,
};
#else
static const int SAFE_LD2450_GPIOS[] = {
    4, 5, 12, 13, 14, 15, 18, 19, 21, 22, 23, 25, 26, 27, 32, 33,
};
#endif
static constexpr size_t SAFE_LD2450_GPIO_COUNT =
    sizeof(SAFE_LD2450_GPIOS) / sizeof(SAFE_LD2450_GPIOS[0]);

static int ld2450RxGpio = -1;
static int ld2450TxGpio = -1;
static uint32_t ld2450StartedMs = 0;
static uint32_t ld2450LastTargetsFrame = 0;
static uint32_t ld2450LastErrorEventMs = 0;
static uint32_t ld2450LastInvalidFrames = 0;
static bool ld2450LastPresence = false;

static bool isSafeLd2450Pin(int gpio) {
    for (size_t i = 0; i < SAFE_LD2450_GPIO_COUNT; i++) {
        if (SAFE_LD2450_GPIOS[i] == gpio) return true;
    }
    return false;
}

void loadLd2450Config() {
    int rxPin = LD2450_DEFAULT_RX_PIN;
    int txPin = LD2450_DEFAULT_TX_PIN;
    Preferences prefs;
    if (prefs.begin("nrsuite", true)) {
        rxPin = prefs.getInt("ld2450_rx_gpio", LD2450_DEFAULT_RX_PIN);
        txPin = prefs.getInt("ld2450_tx_gpio", LD2450_DEFAULT_TX_PIN);
        prefs.end();
    }
    // Preserve target-safe defaults when NVS is blank or contains the old
    // -1 "unset" sentinel.
    if (rxPin < 0 || !isSafeLd2450Pin(rxPin)) rxPin = LD2450_DEFAULT_RX_PIN;
    if (txPin < 0 || !isSafeLd2450Pin(txPin)) txPin = LD2450_DEFAULT_TX_PIN;
    ld2450RxGpio = rxPin;
    ld2450TxGpio = txPin;
    if (ld2450RxGpio == ld2450TxGpio) {
        ld2450RxGpio = LD2450_DEFAULT_RX_PIN;
        ld2450TxGpio = LD2450_DEFAULT_TX_PIN;
    }
}

static void saveLd2450Config() {
    Preferences prefs;
    if (!prefs.begin("nrsuite", false)) return;
    prefs.putInt("ld2450_rx_gpio", ld2450RxGpio);
    prefs.putInt("ld2450_tx_gpio", ld2450TxGpio);
    prefs.end();
}

static void appendLd2450PinOptions(JsonDocument& doc) {
    JsonArray rxPins = doc["ld2450_rx_gpios"].to<JsonArray>();
    JsonArray txPins = doc["ld2450_tx_gpios"].to<JsonArray>();
    for (size_t i = 0; i < SAFE_LD2450_GPIO_COUNT; i++) {
        rxPins.add(SAFE_LD2450_GPIOS[i]);
        txPins.add(SAFE_LD2450_GPIOS[i]);
    }
}

static bool validateLd2450Pins(int rxPin, int txPin, String& error) {
    if (!isSafeLd2450Pin(rxPin)) {
        error = "Unsupported or unsafe LD2450 RX GPIO";
        return false;
    }
    if (!isSafeLd2450Pin(txPin)) {
        error = "Unsupported or unsafe LD2450 TX GPIO";
        return false;
    }
    if (rxPin == txPin) {
        error = "LD2450 RX and TX GPIOs must be different";
        return false;
    }
    return true;
}

static void resetLd2450EventTracking() {
    ld2450StartedMs = millis();
    ld2450LastTargetsFrame = ld2450.validFrames();
    ld2450LastErrorEventMs = 0;
    ld2450LastInvalidFrames = ld2450.invalidFrames();
    ld2450LastPresence = ld2450.targetCount() > 0;
}

static void appendLd2450Status(JsonDocument& doc) {
    const uint32_t now = millis();
    const uint32_t lastFrameMs = ld2450.lastFrameMs();
    doc["active"] = ld2450.active();
    doc["debug"] = ld2450.debugPrint();
    doc["valid_frames"] = ld2450.validFrames();
    doc["invalid_frames"] = ld2450.invalidFrames();
    doc["dropped_bytes"] = ld2450.droppedBytes();
    doc["target_count"] = ld2450.targetCount();
    doc["presence"] = ld2450.targetCount() > 0;
    doc["has_data"] = ld2450.hasData();
    doc["last_frame_ms"] = lastFrameMs;
    doc["uptime_ms"] = now;
    doc["baud"] = LD2450_BAUD;
    doc["rx_pin"] = ld2450RxGpio;
    doc["tx_pin"] = ld2450TxGpio;
    doc["configured"] = isSafeLd2450Pin(ld2450RxGpio) &&
        isSafeLd2450Pin(ld2450TxGpio) &&
        ld2450RxGpio != ld2450TxGpio;
    if (lastFrameMs > 0) {
        doc["last_frame_age_ms"] = now >= lastFrameMs ? (now - lastFrameMs) : 0;
    } else {
        doc["last_frame_age_ms"] = 0;
    }
}

static void sendLd2450StatusResp(uint8_t id, bool ok = true, const char* msg = nullptr) {
    JsonDocument resp;
    resp["ok"] = ok;
    if (msg) resp["msg"] = msg;
    appendLd2450Status(resp);
    appendLd2450PinOptions(resp);
    String json;
    serializeJson(resp, json);
    proto.sendRaw(TYPE_RESP, id, (const uint8_t*)json.c_str(), json.length());
}

void emitLd2450Events() {
    if (!ld2450.active()) return;
    const uint32_t now = millis();
    const uint8_t targetCount = ld2450.targetCount();
    const bool present = targetCount > 0;
    const uint32_t validFrames = ld2450.validFrames();

    if (validFrames != ld2450LastTargetsFrame) {
        ld2450LastTargetsFrame = validFrames;
        JsonDocument ev;
        ev["uptime"] = now;
        ev["target_count"] = targetCount;
        ev["has_data"] = ld2450.hasData();
        ev["valid_frames"] = validFrames;
        JsonArray targets = ev["targets"].to<JsonArray>();
        const Ld2450::Target* data = ld2450.targets();
        for (uint8_t i = 0; i < 3; i++) {
            const Ld2450::Target& target = data[i];
            if (!target.valid) continue;
            JsonObject item = targets.add<JsonObject>();
            item["slot"] = i + 1;
            item["x_mm"] = target.xMm;
            item["y_mm"] = target.yMm;
            item["speed_cm_s"] = target.speedCmS;
            item["resolution_mm"] = target.resolutionMm;
        }
        proto.sendEvent("ld2450_targets", ev);
    }

    if (present != ld2450LastPresence) {
        ld2450LastPresence = present;
        JsonDocument ev;
        ev["uptime"] = now;
        ev["present"] = present;
        ev["target_count"] = targetCount;
        proto.sendEvent("ld2450_presence", ev);
    }

    const uint32_t invalidFrames = ld2450.invalidFrames();
    const bool parseError = invalidFrames > ld2450LastInvalidFrames;
    const bool noData = validFrames == 0 && now - ld2450StartedMs >= 3000;
    bool errorSent = false;
    if ((parseError || noData) && now - ld2450LastErrorEventMs >= 3000) {
        JsonDocument ev;
        ev["kind"] = parseError ? "parse_error" : "no_data";
        ev["msg"] = parseError ? "LD2450 frame parse error" : "No LD2450 frames received";
        ev["active"] = true;
        ev["valid_frames"] = validFrames;
        ev["invalid_frames"] = invalidFrames;
        ev["dropped_bytes"] = ld2450.droppedBytes();
        ev["last_frame_age_ms"] = ld2450.lastFrameMs() > 0
            ? (now >= ld2450.lastFrameMs() ? now - ld2450.lastFrameMs() : 0)
            : 0;
        proto.sendEvent("ld2450_error", ev);
        ld2450LastErrorEventMs = now;
        errorSent = true;
    }
    if (!parseError || errorSent) {
        ld2450LastInvalidFrames = invalidFrames;
    }
}


void ld2450BootStart() {
    loadLd2450Config();
#if LD2450_BOOT_START
    String pinError;
    if (validateLd2450Pins(ld2450RxGpio, ld2450TxGpio, pinError)) {
        ld2450.begin(Serial1, LD2450_BAUD, ld2450RxGpio, ld2450TxGpio,
                     LD2450_BOOT_DEBUG);
    }
#endif
}

bool handleLd2450SetConfigCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        const int rxPin = doc["args"]["rx_gpio"] | -1;
        const int txPin = doc["args"]["tx_gpio"] | -1;
        String error;
        const bool ok = validateLd2450Pins(rxPin, txPin, error);
        if (ok) {
            context.app.ld2450.stop();
            ld2450RxGpio = rxPin;
            ld2450TxGpio = txPin;
            saveLd2450Config();
            resetLd2450EventTracking();
        }
        sendLd2450StatusResp(id, ok, ok ? "ld2450 config saved" : error.c_str());
    
    return true;
}

bool handleLd2450StartCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        String error;
        if (!validateLd2450Pins(ld2450RxGpio, ld2450TxGpio, error)) {
            sendLd2450StatusResp(id, false, error.c_str());
            return true;
        }
        const bool debug = doc["args"]["debug"] | false;
        context.app.ld2450.stop();
        bool ok = context.app.ld2450.begin(
            Serial1,
            LD2450_BAUD,
            ld2450RxGpio,
            ld2450TxGpio,
            debug
        );
        resetLd2450EventTracking();
        sendLd2450StatusResp(id, ok, ok ? "ld2450 started" : "ld2450 start failed");
    
    return true;
}

bool handleLd2450StopCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        context.app.ld2450.stop();
        resetLd2450EventTracking();
        sendLd2450StatusResp(id, true, "ld2450 stopped");
    
    return true;
}

bool handleLd2450StatusCommand(uint8_t id, JsonDocument& doc, CommandContext& context) {
    const char* cmd = doc["cmd"] | "";
    (void)cmd;

        sendLd2450StatusResp(id, true, nullptr);
    
    return true;
}
