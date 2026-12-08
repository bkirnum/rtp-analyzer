#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

#include "process.hpp"

namespace {

void usage() {
  std::cerr << "usage: rtp_process --select selection.json capture.pcap -o outdir [--playout-ms "
            << kDefaultPlayoutWindowMs << "]\n";
}

std::string read_file(const std::string& path, std::string& error) {
  std::ifstream input(path);
  if (!input) {
    error = "cannot read " + path;
    return {};
  }
  std::ostringstream buffer;
  buffer << input.rdbuf();
  return buffer.str();
}

}  // namespace

int main(int argc, char** argv) {
  std::string selection_path;
  std::string capture;
  std::string outdir;
  double playout_ms = kDefaultPlayoutWindowMs;
  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "--help" || arg == "-h") {
      usage();
      return 0;
    }
    if (arg == "--playout-ms") {
      if (i + 1 >= argc) {
        usage();
        return 2;
      }
      try {
        playout_ms = std::stod(argv[++i]);
      } catch (...) {
        usage();
        return 2;
      }
      if (!(playout_ms >= 0)) {
        usage();
        return 2;
      }
      continue;
    }
    if (arg == "--select" || arg == "-o") {
      if (i + 1 >= argc) {
        usage();
        return 2;
      }
      if (arg == "--select") selection_path = argv[++i];
      else outdir = argv[++i];
      continue;
    }
    if (!arg.empty() && arg[0] == '-') {
      usage();
      return 2;
    }
    if (!capture.empty()) {
      usage();
      return 2;
    }
    capture = arg;
  }
  if (selection_path.empty() || capture.empty() || outdir.empty()) {
    usage();
    return 2;
  }

  std::string error;
  const std::string json = read_file(selection_path, error);
  if (!error.empty()) {
    std::cerr << error << "\n";
    return 1;
  }
  ProcessRequest request;
  request.capture_path = capture;
  request.output_directory = outdir;
  request.playout_window_s = playout_ms / 1000.0;
  if (!parse_selection_json(json, request.streams, error)) {
    std::cerr << error << "\n";
    return 1;
  }
  const ProcessResult result = process_selected_streams(request);
  if (!result.error.empty()) {
    std::cerr << result.error << "\n";
    return 1;
  }
  std::cout << "processed " << result.processed_keys.size() << " streams\n";
  for (const StreamProcessStatus& status : result.stream_status) {
    std::cout << "stream " << status.key << " " << status.status;
    if (!status.message.empty()) std::cout << " " << status.message;
    std::cout << "\n";
  }
  for (const std::string& file : result.output_files) std::cout << file << "\n";
  return 0;
}
