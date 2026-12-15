#pragma once

struct AppContext;

/**
 * Serializes access to the shared Wi-Fi radio and centralizes the stop-all
 * transitions used by command handlers and the runtime loop.
 */
class RadioCoordinator {
public:
    using StopCallback = void (*)();

    void setDeauthStopCallback(StopCallback callback) {
        deauthStop_ = callback;
    }

    void stopRadioModules(AppContext& app);
    void stopAllModules(AppContext& app);
    void idle(AppContext& app);

private:
    StopCallback deauthStop_ = nullptr;
};

extern RadioCoordinator radioCoordinator;
