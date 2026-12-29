#include <iostream>
#include <string>

#include "EngineController.cpp"

int main(int argc, char* argv[]) {
    std::string pcapPath, configPath = "config.json";
    bool badArgs = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--config" && i + 1 < argc) configPath = argv[++i];
        else if (pcapPath.empty() && !arg.empty() && arg[0] != '-') pcapPath = arg;
        else badArgs = true;
    }
    if (badArgs || pcapPath.empty()) {
        std::cout << "Usage: netvanguard <capture.pcap> [--config <config.json>]" << std::endl;
        return 1;
    }

    netvanguard::Config config;
    if (!netvanguard::loadConfig(configPath, config))
        std::cout << "[Warning] Config missing or invalid: " << configPath << ", using defaults" << std::endl;

    EngineController controller;
    return controller.runEngine(pcapPath, config) ? 0 : 1;
}
