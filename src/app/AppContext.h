#pragma once

#include <Arduino.h>

class BridgeProtocol;
class BeaconSpammer;
class DeauthDetector;
class HiddenApDetector;
class IrRemote;
class Ld2450;
class MeshManager;
class NetworkModeManager;
class Pn532Nfc;
class PortalManager;
class ScanResultStore;
class Sniffer;
class WifiScanService;
class WpsAttemptDetector;
class WpsLockDetector;
class WpsPixieManager;
#ifdef ENABLE_BLE_HID
class BleProfile;
class BleScanner;
#endif

/**
 * Composition-root view of the long-lived firmware modules.
 *
 * main.cpp constructs the instances once and exposes them through this
 * context. Command domains receive the context rather than reaching for
 * unrelated globals, which keeps module ownership and radio transitions in
 * one place while preserving the existing static allocation profile.
 */
struct AppContext {
    BridgeProtocol& proto;
    Sniffer& sniffer;
    BeaconSpammer& beacon;
    DeauthDetector& deauthDetector;
    HiddenApDetector& hiddenApDetector;
    MeshManager& mesh;
    Ld2450& ld2450;
    IrRemote& irRemote;
    Pn532Nfc& pn532Nfc;
    WpsPixieManager& wpsPixie;
    WpsLockDetector& wpsLockDetector;
    WpsAttemptDetector& wpsAttemptDetector;
    ScanResultStore& scanResults;
    WifiScanService& wifiScan;
    PortalManager* portal;
    NetworkModeManager* networkMode;
#ifdef ENABLE_BLE_HID
    BleScanner* bleScanner;
    BleProfile* bleProfile;
#endif
};
