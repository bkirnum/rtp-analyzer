#pragma once

#include <cstdlib>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <list>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

class Options {
public:
  Options();
  virtual ~Options();

  void UsingValuesFromSDP();
  void ParseCLIArgs(int argc, char* argv[]);

  void GetFirstFilename(std::string& a_strFilename);
  void GetNextFilename(std::string& a_strFilename);

private:
  bool      using_values_from_sdp;
public:
  bool      disable_media_generation;
  bool      disable_csv_generation;
  bool      enable_silence_padding;
  bool      enable_packet_arrays;
  unsigned  silence_padding_limit;
  bool      enable_tone_generation;
  bool      discard_duplicate_packets;
  bool      compensate_invalid_timestamps;
  bool      discard_out_of_order_packets;
  bool      enable_wav;
  bool      ignore_port_rules_;
  bool      ignore_sip_sdp_;

//List of one or more PCAP files to process
private:
  std::list<std::string>::iterator file_names_iter;
  std::list<std::string> file_names_str;

//Composite WAV file containing multiple synchronized channels
  std::string composite_filename_;
//List of SSRC values used to identify streams to be composited
  std::list<unsigned> ssrc_values_;
public:
  bool IsComposite(unsigned a_uiVal);
  void GetCompositeFilename(std::string& a_strFilename);
  unsigned  GetCompositeNumChannels();
};
