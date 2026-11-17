#pragma once

#include <cstdlib>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <list>
#include <map>
#include <memory>
#include <queue>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "Packet.h"

using packet_pair = std::pair<uint16_t, std::shared_ptr<packet>>;

class JitterBuffer {
public:
  JitterBuffer() {};
  virtual ~JitterBuffer() {};

  void Push(std::shared_ptr<packet> packet) {
    queue_.push(std::make_pair(packet->realtime_transport_protocol()->seq_num(), packet));
    if (!max_size_reached_ && queue_.size() == max_size_)
      max_size_reached_ = true;
  };
  std::shared_ptr<packet> Pop(bool drain = false) {
    if ((max_size_reached_ || drain) && !queue_.empty()) {
      packet_pair next_packet;
      next_packet = queue_.top();
      queue_.pop();
      return next_packet.second;
    }
    return nullptr;
  };
  bool IsEmpty() { return !queue_.size(); };
  bool IsFull() { return queue_.size() == max_size_; };

private:
  bool max_size_reached_ = false;
  static const size_t max_size_ = 10;
  // TBD - Does not handle sequence number wrap!!!!!!!!!!!!!!!!!
  std::priority_queue<packet_pair, std::vector<packet_pair>, std::greater<packet_pair>> queue_;

};
