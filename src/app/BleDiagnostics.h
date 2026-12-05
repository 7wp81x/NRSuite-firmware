#pragma once

#include <Arduino.h>

class BridgeProtocol;

#if defined(ENABLE_BLE_HID) && defined(NRSUITE_BLE_HEAP_DIAGNOSTIC)
/** Diagnostic-only heap snapshot emitted through the existing "mem" event. */
void sendBleHeapDiagnostic(BridgeProtocol& proto, const char* stage);
#else
inline void sendBleHeapDiagnostic(BridgeProtocol&, const char*) {}
#endif
