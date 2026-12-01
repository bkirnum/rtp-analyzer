// Test helper. Prints the same stream JSON the WebAssembly module returns.
#include "stream_stats.hpp"

#include <fstream>
#include <iostream>
#include <sstream>
#include <vector>

int main(int argc, char** argv) {
  if (argc != 3) {
    std::cerr << "usage: stream_json capture.pcap selection.json\n";
    return 2;
  }
  std::ifstream input(argv[1], std::ios::binary);
  if (!input) {
    std::cerr << "cannot read " << argv[1] << "\n";
    return 1;
  }
  std::vector<uint8_t> data((std::istreambuf_iterator<char>(input)), {});
  std::ifstream selection_file(argv[2]);
  if (!selection_file) {
    std::cerr << "cannot read " << argv[2] << "\n";
    return 1;
  }
  std::ostringstream text;
  text << selection_file.rdbuf();
  std::vector<StreamSelection> streams;
  MemoryProcessResult result;
  if (!parse_selection_json(text.str(), streams, result.error)) {
    std::cout << process_result_json(result) << "\n";
    return 1;
  }
  result = process_selected_streams_buffer(data.data(), data.size(), streams);
  std::cout << process_result_json(result) << "\n";
  return result.error.empty() ? 0 : 1;
}
