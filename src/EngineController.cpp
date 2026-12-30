#include "parser/PcapReader.h"
#include "stats/TopTalkerHeap.h"
#include <iostream>

class EngineController {
public:
    bool runEngine(const std::string& pcapPath, const netvanguard::Config& config, bool verifyChecksums = true) {
        std::cout << "[Engine] NetVanguard Full Pipeline with IDS Started..." << std::endl;
        
        PcapReader reader(pcapPath, config);
        TopTalkerHeap tracker;
        if (!verifyChecksums) reader.skipChecksumCheck();

        if (!reader.readPackets(tracker)) return false;

        tracker.displayStats();

        if (netvanguard::writeReport("report.html", reader.getProtocolCounts(), tracker.top(), reader.getAlerts()))
            std::cout << "[Info] Report saved to report.html" << std::endl;
        else {
            std::cout << "[Error] Could not write report.html" << std::endl;
            return false;
        }
        return true;
    }
};