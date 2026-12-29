#include <cassert>
#include <iostream>
#include <iterator>
#include "../src/report/ReportGenerator.h"
using namespace netvanguard;

static std::string slurp(const char* p) {
    std::ifstream f(p);
    return std::string(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

int main() {
    TopTalkerHeap heap;
    heap.addTraffic("a", "b", 10);
    heap.addTraffic("c", "b", 30);
    const auto top = heap.top(2);
    assert(top.size() == 2 && top[0].ip == "b" && top[0].bytes == 40 && top[1].ip == "c");

    const Alert bad{1.5, "X", "a", "b", "HIGH", "<script>\"x\",\n</script>"};
    {
        AlertLogger log;
        assert(log.open("t_alerts.json", "t_alerts.csv"));
        log.log(bad);
        log.log(bad);
    }
    assert(writeReport("t_report.html", {1, 0, 0, 0}, top, {bad}));
    assert(slurp("t_report.html").find("<script>") == std::string::npos);
    assert(formatTime(1.5) == "1970-01-01T00:00:01.500Z");
    std::cout << "Report, logger and top talker tests passed\n";
}
