#include "parser/PcapReader.h"
#include "stats/TopTalkerHeap.h"
#include <iostream>

class EngineController {
public:
    void runEngine() {
        std::cout << "[Engine] NetVanguard Full Pipeline with IDS Started..." << std::endl;
        
        PcapReader reader("../samples/nmap_standard_scan.pcap");
        TopTalkerHeap tracker;

        if (!reader.readPackets(tracker)) return;

        tracker.displayStats();

        if (netvanguard::writeReport("../report.html", reader.getProtocolCounts(), tracker.top(), reader.getAlerts()))
            std::cout << "[Info] Report saved to report.html" << std::endl;
        else
            std::cout << "[Error] Could not write report.html" << std::endl;
    }
};