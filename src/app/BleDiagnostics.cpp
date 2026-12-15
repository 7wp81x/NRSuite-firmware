#include "app/BleDiagnostics.h"

#if defined(ENABLE_BLE_HID) && defined(NRSUITE_BLE_HEAP_DIAGNOSTIC)
#include <ArduinoJson.h>
#include "BridgeProtocol.h"

void sendBleHeapDiagnostic(BridgeProtocol& proto, const char* stage) {
    JsonDocument ev;
    ev["stage"] = stage;
    ev["uptime_ms"] = millis();
    ev["free_heap"] = ESP.getFreeHeap();
    ev["heap_min_free"] = ESP.getMinFreeHeap();
    ev["heap_max_alloc"] = ESP.getMaxAllocHeap();
    proto.sendEvent("mem", ev);
}
#endif
