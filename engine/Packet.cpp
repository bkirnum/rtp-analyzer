#include <algorithm>
#include <cstdlib>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include <pcap.h>
#include <sys/socket.h>

#include "Options.h"
#include "Packet.h"
#include "rtptypes.h"

extern Options global_options_;
extern std::map<std::string, std::map<std::string, std::string>> global_map_port_payload_type_codec_;
extern std::map<std::string, std::map<std::string, std::map<std::string, std::string>>> global_map_port_payload_type_options_;
extern std::map<std::string, std::string> global_map_ip_address_filter_dst_;
extern std::map<std::string, std::string> global_map_udp_port_filter_src_;
extern std::map<std::string, std::string> global_map_udp_port_filter_dst_;

namespace {

uint16_t read_be16(const uint8_t* ptr) {
  return static_cast<uint16_t>((static_cast<uint16_t>(ptr[0]) << 8) | ptr[1]);
}

uint32_t read_be32(const uint8_t* ptr) {
  return (static_cast<uint32_t>(ptr[0]) << 24) |
         (static_cast<uint32_t>(ptr[1]) << 16) |
         (static_cast<uint32_t>(ptr[2]) << 8) |
         static_cast<uint32_t>(ptr[3]);
}

}  // namespace

/////////////////////////////////////////////////////////////////////////////
linux_cooked_capture::linux_cooked_capture(const std::vector<uint8_t>& data, size_t start, size_t size)
   : link_layer::link_layer(start, size)
   , packet_type_(0)
   , address_type_(0)
   , address_length_(0)
   , unused_(0) {
  std::ostringstream oss_mac_address;
  size_ = 0;

  packet_type_ = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
  address_type_ = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
  address_length_ = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;

  if (address_length_ == 6) {
    oss_mac_address << std::setfill('0') << std::hex
       << std::setw(2) << (unsigned)data[start + size_+ 0] << ":"
       << std::setw(2) << (unsigned)data[start + size_+ 1] << ":"
       << std::setw(2) << (unsigned)data[start + size_+ 2] << ":"
       << std::setw(2) << (unsigned)data[start + size_+ 3] << ":"
       << std::setw(2) << (unsigned)data[start + size_+ 4] << ":"
       << std::setw(2) << (unsigned)data[start + size_+ 5];
    size_ += 6;
  } else {
    size_ += address_length_;
  }
  source_ = oss_mac_address.str();
  oss_mac_address.str("");
  oss_mac_address.clear();

  size_ += 2;//Unused / Reserved

  uint16_t protocol = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
  switch (protocol) {
    //IP
  case 0x0800:
    protocol_ = "IPv4";
    break;
  case 0x0806:
    protocol_ = "ARP";
    break;
  case 0x8137:
    protocol_ = "IPX";
    break;
  case 0x86dd:
    protocol_ = "IPv6";
    break;
  case 0x8100:
    {
       //Virtual LAN
       uint16_t vlan_protocol;

       size_ += 2; //Skip past Priority, DEI, and ID bytes
       vlan_protocol = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
       switch (vlan_protocol) {
          //IP
       case 0x0800:
          protocol_ = "IPv4";
          break;
       case 0x0806:
          protocol_ = "ARP";
          break;
       case 0x8137:
          protocol_ = "IPX";
          break;
       case 0x86dd:
          protocol_ = "IPv6";
          break;
       default:
          protocol_ = "???";
          break;
       }
    }
    break;
  default:
    protocol_ = "???";
    break;
  }
}
/////////////////////////////////////////////////////////////////////////////
ethernet_protocol::ethernet_protocol(const std::vector<uint8_t>& data, size_t start, size_t size)
   : link_layer::link_layer(start, size)
   , destination_("") {
  std::ostringstream oss_mac_address;

   size_ = 0;

   oss_mac_address << std::setfill('0') << std::hex
      << std::setw(2) << (unsigned)data[start + size_+ 0] << ":"
      << std::setw(2) << (unsigned)data[start + size_+ 1] << ":"
      << std::setw(2) << (unsigned)data[start + size_+ 2] << ":"
      << std::setw(2) << (unsigned)data[start + size_+ 3] << ":"
      << std::setw(2) << (unsigned)data[start + size_+ 4] << ":"
      << std::setw(2) << (unsigned)data[start + size_+ 5];
   size_ += 6;
   destination_  = oss_mac_address.str();
   oss_mac_address.str("");
   oss_mac_address.clear();

   oss_mac_address << std::setfill('0') << std::hex
      << std::setw(2) << (unsigned)data[start + size_+ 0] << ":"
      << std::setw(2) << (unsigned)data[start + size_+ 1] << ":"
      << std::setw(2) << (unsigned)data[start + size_+ 2] << ":"
      << std::setw(2) << (unsigned)data[start + size_+ 3] << ":"
      << std::setw(2) << (unsigned)data[start + size_+ 4] << ":"
      << std::setw(2) << (unsigned)data[start + size_+ 5];
   size_ += 6;
   source_ = oss_mac_address.str();
   oss_mac_address.str("");
   oss_mac_address.clear();

   uint16_t protocol = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
   switch (protocol) {
      //IP
   case 0x0800:
      protocol_ = "IPv4";
      break;
   case 0x0806:
      protocol_ = "ARP";
      break;
   case 0x8137:
      protocol_ = "IPX";
      break;
   case 0x86dd:
      protocol_ = "IPv6";
      break;
   case 0x8100:
      {
         //Virtual LAN
         uint16_t vlan_protocol;

         size_ += 2; //Skip past Priority, DEI, and ID bytes
         vlan_protocol = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
         switch (vlan_protocol)
         {
            //IP
         case 0x0800:
            protocol_ = "IPv4";
            break;
         case 0x0806:
            protocol_ = "ARP";
            break;
         case 0x8137:
            protocol_ = "IPX";
            break;
         case 0x86dd:
            protocol_ = "IPv6";
            break;
         default:
            protocol_ = "???";
            break;
         }
      }
      break;
   default:
      protocol_ = "???";
      break;
   }
}

null_loopback_protocol::null_loopback_protocol(const std::vector<uint8_t>& data, size_t start, size_t size)
   : link_layer::link_layer(start, size)
   , family_("")
{
  size_ = 0;

  //uint32_t family = ntohl(*(uint32_t*)&data[start + size_]); size_ += 4;
  uint32_t family = *(uint32_t*)&(data[start + size_]); size_ += 4;
  switch (family) {
  case AF_INET:
    family_ = "IP";
    protocol_ = "IPv4";
    break;
  case AF_INET6:
    family_ = "IP";
    protocol_ = "IPv6";
    break;
  default:
    family_ = "???";
    protocol_ = "????";
    break;
  }
}
///////////////////////////////////////////////////////////////////

internet_protocol::internet_protocol(const std::vector<uint8_t>& data, size_t start, size_t size, std::string mode)
   : internet_layer::internet_layer(start, size)
   , version_(0)
   , header_length_(0)
   , differentiated_services_(0)
   , total_length_(0)
   , identification_(0)
   , fragmented_(false)
   , more_fragments_(false)
   , fragment_offset_(0)
   , time_to_live_(0)
   , header_checksum_(0)
   , checksum_valid_(false) {
  std::ostringstream oss_ip_address;

  size_ = 0;

  version_ = (uint8_t)((data[start + size_] & 0xf0) >> 4);
  if (version_ == 4) {
    union {
      struct {
        uint16_t fragment_offset : 13;
        uint16_t more_fragments : 1;
        uint16_t dont_fragment : 1;
        uint16_t reserved : 1;
      } fields;
      uint16_t word;
    } flags;

    header_length_ = (uint8_t)((data[start + size_++] & 0x0f) * 4);
    differentiated_services_ = (uint8_t)data[start + size_++];
    total_length_ = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
    identification_ = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
    flags.word = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
    fragmented_ = (flags.fields.dont_fragment == 0);
    more_fragments_ = (flags.fields.more_fragments == 1);
    fragment_offset_ = flags.fields.fragment_offset;
    time_to_live_ = (uint8_t)data[start + size_++];
    
    uint8_t protocol = (uint8_t)data[start + size_++];
    switch (protocol) {
    case TCP:
      protocol_ = "TCP";
      break;
    case UDP:
      protocol_ = "UDP";
      break;
    default:
      return;
     }

    header_checksum_ = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;

    if (mode == "IPv4")
    {
      oss_ip_address << (unsigned)data[start + size_ + 0] << "." << (unsigned)data[start + size_+ 1] << "." << (unsigned)data[start + size_+ 2] << "." << (unsigned)data[start + size_+ 3];
      size_ += 4;
      address_src_ = oss_ip_address.str();
      oss_ip_address.str("");
      oss_ip_address.clear();
      oss_ip_address << (unsigned)data[start + size_+ 0] << "." << (unsigned)data[start + size_+ 1] << "." << (unsigned)data[start + size_+ 2] << "." << (unsigned)data[start + size_+ 3];
      size_ += 4;
      address_dst_ = oss_ip_address.str();
      oss_ip_address.str("");
      oss_ip_address.clear();
    }
  }
  else if (version_ == 6)
  {
    size_ += 6;

    uint8_t protocol = (uint8_t)data[start + size_++];
    switch (protocol)
    {
    case TCP:
      protocol_ = "TCP";
      break;
    case UDP:
      protocol_ = "UDP";
      break;
    default:
      return;
     }

    size_ += 1;

    if (mode == "IPv6") {
      unsigned digits[8];
      for (int i = 0; i < 8; i++) {
        digits[i] = (unsigned)ntohs(*(uint16_t*)&data[start + size_]);
        size_ += 2;
      }
      oss_ip_address << std::setfill('0') << std::hex
         << std::setw(4) << digits[0] << ":"
         << std::setw(4) << digits[1] << ":"
         << std::setw(4) << digits[2] << ":"
         << std::setw(4) << digits[3] << ":"
         << std::setw(4) << digits[4] << ":"
         << std::setw(4) << digits[5] << ":"
         << std::setw(4) << digits[6] << ":"
         << std::setw(4) << digits[7];
      address_src_ = oss_ip_address.str();
      oss_ip_address.str("");
      oss_ip_address.clear();
      for (int i = 0; i < 8; i++)
      {
        digits[i] = (unsigned)ntohs(*(uint16_t*)&data[start + size_]);
        size_ += 2;
      }
      oss_ip_address << std::setfill('0') << std::hex
         << std::setw(4) << digits[0] << ":"
         << std::setw(4) << digits[1] << ":"
         << std::setw(4) << digits[2] << ":"
         << std::setw(4) << digits[3] << ":"
         << std::setw(4) << digits[4] << ":"
         << std::setw(4) << digits[5] << ":"
         << std::setw(4) << digits[6] << ":"
         << std::setw(4) << digits[7];
      address_dst_ = oss_ip_address.str();
      oss_ip_address.str("");
      oss_ip_address.clear();
    }
  }
}

internet_protocol::~internet_protocol() {
}

void internet_protocol::verify_checksum(const std::vector<uint8_t>& data) {
   unsigned long   sum = 0;
   unsigned    sum_item = 0;
   unsigned    checksum = 0;
   unsigned    sum_not = 0;
   uint16_t* tmp_sum_item = NULL;
   uint8_t*  ip_header = NULL;

   ip_header = (uint8_t*)&data[0];

   // For IPv6, there is no IP header checksum
   if (version_ == 6) {
      checksum_valid_ = true;
      return;
   }
   for (int i = 0; i < 10; i++) {
      tmp_sum_item = (uint16_t*)&ip_header[i];
      // If it's the checksum 'pair', assigns it to checksum
      if (i == CHECK_SUM - 1) {
         checksum = ntohs(*tmp_sum_item);
         sum_item = 0;
      } else {
         sum_item = ntohs(*tmp_sum_item);
      }
      //      if (sum_item < 0) sum_item = - sum_item;
      //      sum_item = ~sum_item;
      sum += sum_item;
   }
   sum = (sum & 0xffff) + (sum >> 16);	/* add overflow counts */
   sum = (sum & 0xffff) + (sum >> 16);	/* once again */
                                       // sum_not is the bitwise not of sum.
   sum_not = (unsigned)~sum;
   // if the two number are equal - we've got a packet->
   if (sum_not == checksum) checksum_valid_ = true;
   else checksum_valid_ = true;
   // For some reason we have lots of checksum failures (Ethereal confirms this) so lets not add clutter.
   //else return fakse;
}
///////////////////////////////////////////////////////////////////

transmission_control_protocol::transmission_control_protocol(const std::vector<uint8_t>& data, size_t start, size_t size)
   : transport_layer::transport_layer(start, size) {
   size_ = 0;

   port_src_ = std::to_string((unsigned)ntohs(*(uint16_t*)&data[start + size_])); size_ += 2;
   port_dst_ = std::to_string((unsigned)ntohs(*(uint16_t*)&data[start + size_])); size_ += 2;

   sequence_number_ = read_be32(&data[start + size_]); size_ += 4;
   acknowledgment_number_ = read_be32(&data[start + size_]); size_ += 4;
   misc_.bytes = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
   window_ = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
   checksum_ = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
   urgent_pointer_ = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;

   //Skip past options and padding.
   size_ = misc_.bits.data_offset * 4; //header size_ in bytes
}

packet_list::~packet_list() {
   for (auto it = packets_.begin(); it != packets_.end(); ) {
      it = packets_.erase(it);
   }
}

void packet_list::put(std::shared_ptr<packet> packet) {
   packets_.push_back(packet);
}

bool fragmented_packet_list::get(std::shared_ptr<packet> packet) {
   std::vector<std::shared_ptr<class packet>> matched;
   for (auto it = packets_.begin(); it != packets_.end(); ) {
      if ((*it)->internet_protocol()->identification() == packet->internet_protocol()->identification()) {
         matched.push_back(*it);
         it = packets_.erase(it);
      } else {
         it++;
      }
   }
   std::stable_sort(matched.begin(), matched.end(), [](const std::shared_ptr<class packet>& a, const std::shared_ptr<class packet>& b) {
      return a->internet_protocol()->fragment_offset() < b->internet_protocol()->fragment_offset();
   });
   size_t start = packet->transport_layer()->start();
   for (const auto& fragment : matched) {
      packet->insert(start, fragment->begin() + fragment->transport_layer()->start(), fragment->end());
      start += fragment->transport_layer()->size();
   }
   return true;
}

bool segmented_packet_list::get(std::shared_ptr<packet> packet) {
   std::vector<std::shared_ptr<class packet>> matched;
   for (auto it = packets_.begin(); it != packets_.end(); ) {
      if (
         ((*it)->transmission_control_protocol()->port_src() == packet->transmission_control_protocol()->port_src()) &&
         ((*it)->transmission_control_protocol()->port_dst() == packet->transmission_control_protocol()->port_dst())
         ) {
         matched.push_back(*it);
         it = packets_.erase(it);
      } else {
         it++;
      }
   }
   std::stable_sort(matched.begin(), matched.end(), [](const std::shared_ptr<class packet>& a, const std::shared_ptr<class packet>& b) {
      return uint32_delta(
         static_cast<uint32_t>(a->transmission_control_protocol()->sequence_number()),
         static_cast<uint32_t>(b->transmission_control_protocol()->sequence_number())) < 0;
   });
   size_t start = packet->application_layer()->start();
   for (const auto& segment : matched) {
      packet->insert(start, segment->begin() + segment->application_layer()->start(), segment->end());
      start += segment->application_layer()->size();
   }
   return true;
}

user_datagram_protocol::user_datagram_protocol(const std::vector<uint8_t>& data, size_t start, size_t size)
   : transport_layer::transport_layer(start, size) {
   size_ = 0;
   port_src_ = std::to_string((unsigned)ntohs(*(uint16_t*)&data[start + size_])); size_ += 2;
   port_dst_ = std::to_string((unsigned)ntohs(*(uint16_t*)&data[start + size_])); size_ += 2;
   length_ = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
   checksum_ = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
}

///////////////////////////////////////////////////////////////////////

virtual_extensible_lan::virtual_extensible_lan(
     const std::vector<uint8_t>& data
   , size_t    start
   , size_t    size
   , unsigned packet_no
   , int       link_layer_type)
   : application_layer::application_layer(start, size)
   , gbp_extension_(false)
   , vx_lan_network_id_(false)
   , dont_learn_(false)
   , policy_applied_(false)
   , group_policy_id_(0)
   , vx_lan_network_identifier_(0) {
   const uint16_t flags_gbp_extension_mask = 0x8000;
   const uint16_t flags_vx_lan_network_id_mask = 0x0800;
   const uint16_t flags_dont_learn_mask = 0x0040;
   const uint16_t flags_policy_applied__mask = 0x0008;
   const uint16_t flags_reserved_mask = static_cast<const uint16_t>(~(flags_gbp_extension_mask + flags_vx_lan_network_id_mask + flags_dont_learn_mask + flags_policy_applied__mask));
   uint16_t flags;

   size_ = 0;
   flags = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
   if (!(flags & flags_reserved_mask)) {
      gbp_extension_ = flags & flags_gbp_extension_mask;
      vx_lan_network_id_ = flags & flags_vx_lan_network_id_mask;
      dont_learn_ = flags & flags_dont_learn_mask;
      policy_applied_ = flags & flags_policy_applied__mask;
   }
   group_policy_id_ = (int)ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
   if (vx_lan_network_id_) {
      vx_lan_network_identifier_ = ntohl(*(unsigned long*)&data[start + size_]); size_ += 4;
      vx_lan_network_identifier_ >>= 8;
   } else {
      size_ += 4;
   }
}

media_port::media_port(const std::string& port)
   : port_(port) {
}

namespace {

bool is_digit(char ch) { return ch >= '0' && ch <= '9'; }
bool is_token_space(char ch) { return ch == ' ' || ch == '\t'; }

// Line break at `from`. `skip` is 1 for LF or a bare CR, and 2 for CRLF.
size_t line_break_at(const std::string& text, size_t from, size_t& skip) {
  skip = 0;
  if (from > text.size()) return std::string::npos;
  const size_t lf = text.find('\n', from);
  const size_t cr = text.find('\r', from);
  if (lf == std::string::npos && cr == std::string::npos) return std::string::npos;
  if (cr != std::string::npos && (lf == std::string::npos || cr < lf)) {
    skip = (cr + 1 < text.size() && text[cr + 1] == '\n') ? 2 : 1;
    return cr;
  }
  if (lf > from && text[lf - 1] == '\r') {
    skip = 2;
    return lf - 1;
  }
  skip = 1;
  return lf;
}

std::string safe_substr(const std::string& text, size_t pos, size_t count = std::string::npos) {
  if (pos > text.size()) return {};
  if (count != std::string::npos && pos + count > text.size()) count = text.size() - pos;
  return text.substr(pos, count);
}

bool next_line(std::string& text, std::string& line) {
  if (text.empty()) return false;
  size_t skip = 0;
  const size_t end = line_break_at(text, 0, skip);
  if (end == std::string::npos) {
    line.swap(text);
    text.clear();
    return true;
  }
  line.assign(text, 0, end);
  const size_t next = end + skip;
  text.erase(0, next > text.size() ? text.size() : next);
  return true;
}

std::string trim_copy(std::string text) {
  size_t begin = 0;
  while (begin < text.size() && is_token_space(text[begin])) begin++;
  size_t end = text.size();
  while (end > begin && (is_token_space(text[end - 1]) || text[end - 1] == '\r')) end--;
  return text.substr(begin, end - begin);
}

}  // namespace

session_initiation_protocol::session_initiation_protocol(const std::vector<uint8_t>& data, size_t start, size_t size)
   : application_layer::application_layer(start, size)
   , has_sdp_(false) {
   session_initiation_protocol_ = std::string((const char*)&data[start_], (size_t)size_);

   size_t pos_beg = 0;
   size_t pos_end = 0;

   //Break up SIP into Request-Line, Message-Header, and Message Body.
     std::string remaining = session_initiation_protocol_;

   if (std::string::npos == session_initiation_protocol_.find("Content-Type: application/sdp")) {
      reset();
      return;
   }
   has_sdp_ = true;

   try {
   request_line_ = safe_substr(remaining, 0, remaining.find_first_of("\r\n"));
   if (request_line_.length() >= remaining.length()) {
      reset();
      return;
   }
   remaining = safe_substr(remaining, request_line_.length() + 1);
   if (request_line_.empty()) {
      reset();
      return;
   }
   if ((std::string::npos == request_line_.find("INVITE")) && (std::string::npos == request_line_.find("PRACK")) && (std::string::npos == request_line_.find("200 OK"))) {
      reset();
      return;
   }

   const size_t header_start = remaining.find_first_not_of("\r\n");
   if (header_start == std::string::npos) {
      reset();
      return;
   }
   remaining = safe_substr(remaining, header_start);
   if (remaining.empty()) {
      reset();
      return;
   }

   if (std::string::npos != (pos_beg = remaining.find("From:"))) {
      pos_beg = remaining.find("sip:", pos_beg);
      if (pos_beg != std::string::npos) {
         pos_end = remaining.find_first_of(">;\r\n", pos_beg);
         from_ = pos_end == std::string::npos ? safe_substr(remaining, pos_beg) : safe_substr(remaining, pos_beg, pos_end - pos_beg);
      }
   }

   if (std::string::npos != (pos_beg = remaining.find("To:"))) {
      pos_beg = remaining.find("sip:", pos_beg);
      if (pos_beg != std::string::npos) {
         pos_end = remaining.find_first_of(">;\r\n", pos_beg);
         to_ = pos_end == std::string::npos ? safe_substr(remaining, pos_beg) : safe_substr(remaining, pos_beg, pos_end - pos_beg);
      }
   }

   const std::string call_id("Call-ID: ");
   if (std::string::npos != (pos_beg = remaining.find(call_id))) {
      pos_beg += call_id.length();
      pos_end = remaining.find_first_of("\r\n", pos_beg);
      if (std::string::npos == pos_end) {
         call_id_ = remaining.substr(pos_beg);
      } else {
         call_id_ = remaining.substr(pos_beg, pos_end - pos_beg);
      }
   }

   const std::string content_type("Content-Type: ");
   if (std::string::npos != (pos_beg = remaining.find(content_type))) {
      pos_beg += content_type.length();
      pos_end = remaining.find_first_of("\r\n", pos_beg);
      if (std::string::npos == pos_end) {
         content_type_ = remaining.substr(pos_beg);
      } else {
         content_type_ = remaining.substr(pos_beg, pos_end - pos_beg);
      }
   }

   const std::string connection_address("c=IN IP");
   if (std::string::npos != (pos_beg = remaining.find(connection_address))) {
      pos_beg += connection_address.length();
      if (pos_beg + 2 <= remaining.size()) pos_beg += 2; // for the "4 " or the "6 "
      pos_end = remaining.find_first_of("\r\n", pos_beg);
      connection_address_ = pos_end == std::string::npos ? safe_substr(remaining, pos_beg) : safe_substr(remaining, pos_beg, pos_end - pos_beg);
   }

   // Every m= line, not only the first audio and first video. A later m= for
   // the same media type replaces the port recorded for that type.
   std::string scan = remaining;
   std::string media_line;
   while (next_line(scan, media_line)) {
      if (media_line.compare(0, 2, "m=") != 0) continue;
      parse_media_description(media_line);
      std::string media_type;
      if (media_line.find("m=audio") != std::string::npos) media_type = "audio";
      else if (media_line.find("m=video") != std::string::npos) media_type = "video";
      if (media_type.empty() || !map_media_type_port_.count(media_type)) continue;
      const std::string port = map_media_type_port_[media_type];
      std::string after = scan;
      std::string attribute;
      while (next_line(after, attribute)) {
         if (attribute.compare(0, 2, "m=") == 0) break;
         if (attribute.compare(0, 7, "a=rtcp:") == 0) {
            const size_t digit = attribute.find_first_of("0123456789");
            if (digit == std::string::npos) continue;
            size_t digit_end = digit;
            while (digit_end < attribute.size() && is_digit(attribute[digit_end])) digit_end++;
            map_media_type_control_port_[media_type] = attribute.substr(digit, digit_end - digit);
         } else if (attribute.compare(0, 10, "a=rtcp-mux") == 0) {
            map_port_rtcp_mux_[port] = true;
            map_media_type_control_port_[media_type] = port;
         }
      }
   }
   } catch (...) {
      reset();
   }
}

void session_initiation_protocol::reset() {
   has_sdp_ = false;
   session_initiation_protocol_ = "";
   request_line_ = "";
   from_ = "";
   to_ = "";
   call_id_ = "";
   content_type_ = "";
   connection_address_ = "";
}

void session_initiation_protocol::parse_media_description(const std::string& media_description) {
   unsigned long pos_beg = 0;
   unsigned long pos_end = 0;
  std::string port;
  std::string media_type;
   if (std::string::npos != media_description.find("m=audio")) media_type = "audio";
   else if (std::string::npos != media_description.find("m=video")) media_type = "video";
   else return;

   pos_beg = media_description.find_first_of("0123456789");
   if (pos_beg == std::string::npos) return;
   pos_end = media_description.find_first_not_of("0123456789", pos_beg);
   if (std::string::npos == pos_end) {
      //media port with no payload types??
      port = safe_substr(media_description, pos_beg);
      map_media_type_port_[media_type] = port;
      map_port_media_type_[port] = media_type;
   } else {
      port = safe_substr(media_description, pos_beg, pos_end - pos_beg);
      map_media_type_port_[media_type] = port;
      map_port_media_type_[port] = media_type;
      if (std::string::npos != (pos_beg = media_description.find("RTP/AVP"))) map_port_encrypted_[map_media_type_port_[media_type]] = false;
      else if (std::string::npos != (pos_beg = media_description.find("RTP/SAVP"))) map_port_encrypted_[map_media_type_port_[media_type]] = true;
      else return;  //not AVP or SAVP
      if (std::string::npos != (pos_beg = media_description.find_first_of("0123456789", pos_beg))) {
        std::istringstream ss(media_description.substr(pos_beg));
        std::string payload_type;
         while (ss >> payload_type) map_port_payload_types_[port].insert(payload_type);
      }
   }
}

void session_initiation_protocol::codec_info(std::map<std::string, std::map<std::string, std::string>>& map_port_payload_type_codec, std::map<std::string, std::map<std::string, std::map<std::string, std::string>>>& map_payload_type_options) {
  try {
   rtpmap_parameters_.clear();
   std::string rest = session_initiation_protocol_;
   std::string line;
   std::string media_type;
   std::string port;
   while (next_line(rest, line)) {
      line = trim_copy(line);
      if (line.compare(0, 2, "m=") == 0) {
         media_type.clear();
         port.clear();
         if (line.find("m=audio") != std::string::npos) media_type = "audio";
         else if (line.find("m=video") != std::string::npos) media_type = "video";
         if (media_type.empty()) continue;
         parse_media_description(line);
         if (map_media_type_port_.count(media_type)) port = map_media_type_port_[media_type];
         continue;
      }
      if (port.empty() || line.compare(0, 2, "a=") != 0) continue;
      const size_t colon = line.find(':');
      if (colon == std::string::npos || colon < 2) continue;
      const std::string type = line.substr(2, colon - 2);
      const std::string value = line.substr(colon + 1);
      if (type == "rtpmap") {
         size_t i = 0;
         while (i < value.size() && is_token_space(value[i])) i++;
         const size_t pt_begin = i;
         while (i < value.size() && is_digit(value[i])) i++;
         if (i == pt_begin) continue;
         const std::string payload_type = value.substr(pt_begin, i - pt_begin);
         while (i < value.size() && is_token_space(value[i])) i++;
         const size_t name_begin = i;
         while (i < value.size() && value[i] != '/' && !is_token_space(value[i])) i++;
         if (i == name_begin || i >= value.size() || value[i] != '/') continue;
         const std::string rtpmap_codec = value.substr(name_begin, i - name_begin);
         i++;
         const size_t rate_begin = i;
         while (i < value.size() && value[i] != '/' && !is_token_space(value[i])) i++;
         if (i == rate_begin) continue;
         std::string rtpmap_rate = value.substr(rate_begin, i - rate_begin);
         std::string rtpmap_channels;
         if (i < value.size() && value[i] == '/') {
            i++;
            const size_t channel_begin = i;
            while (i < value.size() && !is_token_space(value[i])) i++;
            rtpmap_channels = value.substr(channel_begin, i - channel_begin);
         }
         //EVS Kapanga hack - They offer EVS/-1 when it should be EVS/16000
         if (rtpmap_codec == "EVS" && rtpmap_rate == "-1") rtpmap_rate = "16000";
         const std::string codec = rtpmap_codec + "/" + rtpmap_rate;
         map_port_payload_type_codec[port][payload_type] = codec;
         global_map_port_payload_type_codec_[port][payload_type] = codec;
         if (!rtpmap_channels.empty()) {
            rtpmap_parameters_[port][payload_type] = rtpmap_channels;
            map_payload_type_options[media_type][payload_type]["rtpmap_channels"] = rtpmap_channels;
         }
         if (rtpmap_codec == "EVS") {
            if (!rtpmap_rate.empty()) map_payload_type_options[media_type][payload_type]["sample_rate"] = rtpmap_rate;
            if (!rtpmap_channels.empty()) map_payload_type_options[media_type][payload_type]["channels"] = rtpmap_channels;
         }
      } else if (type == "fmtp") {
         size_t i = 0;
         while (i < value.size() && is_token_space(value[i])) i++;
         const size_t pt_begin = i;
         while (i < value.size() && is_digit(value[i])) i++;
         if (i == pt_begin) continue;
         const std::string payload_type = value.substr(pt_begin, i - pt_begin);
         while (i < value.size() && is_token_space(value[i])) i++;
         std::string params = value.substr(i);
         while (!params.empty()) {
            const size_t semi = params.find(';');
            const std::string piece = semi == std::string::npos ? params : params.substr(0, semi);
            params = semi == std::string::npos ? std::string() : params.substr(semi + 1);
            const size_t eq = piece.find('=');
            if (eq == std::string::npos || eq == 0) continue;
            std::string option = trim_copy(piece.substr(0, eq));
            const std::string option_value = piece.substr(eq + 1);
            if (!option.empty()) map_payload_type_options[media_type][payload_type][option] = option_value;
         }
      }
   }
  } catch (...) {
   // A broken SDP is skipped. Detection of the rest of the capture continues.
  }
}

std::string session_initiation_protocol::media_port(const std::string& type) {
   if (!map_media_type_port_.count(type)) return {};
   return map_media_type_port_[type];
}

std::string session_initiation_protocol::control_port(const std::string& type) {
   if (!map_media_type_control_port_.count(type)) return {};
   return map_media_type_control_port_[type];
}

bool session_initiation_protocol::port_rtcp_mux(const std::string& port) {
   if (!map_port_rtcp_mux_.count(port)) return false;
   return map_port_rtcp_mux_[port];
}

bool session_initiation_protocol::port_encrypted(const std::string& port) {
   if (!map_port_encrypted_.count(port)) return false;
   return map_port_encrypted_[port];
}

#if 0
realtime_transport_control_protocol_payload::realtime_transport_control_protocol_payload(const vector<uint8_t>& data, size_t start, size_t size)
   : application_layer::application_layer(start, size)
   , version_(0)
   , padding_(0)
   , packet_type_("")
   , length_(0)
{

}
#endif

realtime_transport_control_protocol::realtime_transport_control_protocol(const std::vector<uint8_t>& data, size_t start, size_t size)
   : application_layer::application_layer(start, size) {
   union {
      struct {
         uint8_t fmt : 5;
         uint8_t padding : 1;
         uint8_t version : 2;
      } fields;
      uint8_t byte;
   } flags;
   union {
      struct {
         uint8_t plt : 7;
         uint8_t marker : 1;
      } fields;
      uint8_t byte;
   } plt_marker_or_rtcp_id;

   size_ = 0;
   int rtcp_count = 0;
   rtcp_ = "";
   do {
      flags.byte = data[start + size_++];
      if ((flags.fields.version != 2) && (flags.fields.version != 0)) {
         reset();
         return;
      }

      plt_marker_or_rtcp_id.byte = data[start + size_++];
      uint16_t length = 0;
      switch (plt_marker_or_rtcp_id.byte) {
      case 192: // FIR
         rtcp_ += "FIR ";
         length = ntohs(*(uint16_t*)&data[start + size_]) * 4; size_ += 2;
         size_ += length;
         rtcp_count++;
         break;
      case 193:
        rtcp_ += "NACK ";
        length = ntohs(*(uint16_t*)&data[start + size_]) * 4; size_ += 2;
        size_ += length;
        rtcp_count++;
        break;
      case 195: // IJ
         length = ntohs(*(uint16_t*)&data[start + size_]) * 4; size_ += 2;
         size_ += length;
         rtcp_count++;
         break;
      case 200: // SR
         length = ntohs(*(uint16_t*)&data[start + size_]) * 4; size_ += 2;
         size_ += length;
         rtcp_count++;
         break;
      case 201: // RR
         length = ntohs(*(uint16_t*)&data[start + size_]) * 4; size_ += 2;
         size_ += length;
         rtcp_count++;
         break;
      case 202: // SDES
         length = ntohs(*(uint16_t*)&data[start + size_]) * 4; size_ += 2;
         size_ += length;
         rtcp_count++;
         break;
      case 203: // BYE
         length = ntohs(*(uint16_t*)&data[start + size_]) * 4; size_ += 2;
         size_ += length;
         rtcp_count++;
         break;
      case 204: // APP
         length = ntohs(*(uint16_t*)&data[start + size_]) * 4; size_ += 2;
         size_ += length;
         rtcp_count++;
         break;
      case 205: { // Transport layer FB message (RTPFB)
        std::ostringstream rtpfb;
         length = ntohs(*(uint16_t*)&data[start + size_]) * 4; size_ += 2;
         rtpfb << "RTPFB [ ";
         switch (flags.fields.fmt) {
       case 1: { // Generic NACK
            unsigned ssrc_value;
            unsigned pid;
            unsigned blp;
            rtpfb << "Generic NACK ( ";
            ssrc_value = ntohl(*(unsigned*)&data[start + size_]); size_ += 4;
            rtpfb << "0x" << std::hex << std::setw(8) << std::setfill('0') << ssrc_value << ", ";
            ssrc_value = ntohl(*(unsigned*)&data[start + size_]); size_ += 4;
            rtpfb << "0x" << std::hex << std::setw(8) << std::setfill('0') << ssrc_value << ", ";
            pid = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
            rtpfb << std::dec << pid << ", ";
            blp = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
            rtpfb << std::dec << blp << " ) ";
            //size_ += length;
            break;
         }
         case 3:  // TMMBR
            rtpfb << "TMMBR ";
            size_ += length;
            break;
         case 4:  // TMMBN
            rtpfb << "TMMBN ";
            size_ += length;
            break;
         default:
            size_ += length;
            break;
         }
         rtpfb << " ] ";
         rtcp_ += rtpfb.str();
         rtcp_count++;
         break;
      }
      case 206: { // Payload-speciifc FB message (PSFB)
        std::ostringstream psfb;
         psfb << "PSFB [ ";
         length = ntohs(*(uint16_t*)&data[start + size_]) * 4; size_ += 2;
         switch (flags.fields.fmt) {
         case 1: { // PLI
            unsigned ssrc_value;
            psfb << " PLI ( ";
            ssrc_value = ntohl(*(unsigned*)&data[start + size_]); size_ += 4;
            psfb << "0x" << std::hex << std::setw(8) << std::setfill('0') << ssrc_value << ", ";
            ssrc_value = ntohl(*(unsigned*)&data[start + size_]); size_ += 4;
            psfb << "0x" << std::hex << std::setw(8) << std::setfill('0') << ssrc_value << " ) ";
            //size_ += length;
            break;
         }
         case 4: { // FIR
            const size_t packet_end = size_ + length;
            if (packet_end > size) {
               reset();
               return;
            }
            psfb << " FIR ( ";
            if (length >= 8) {
               size_t fci_offset = size_ + 8;
               bool first = true;
               while (fci_offset + 8 <= packet_end) {
                  if (!first) psfb << ", ";
                  first = false;
                  const uint32_t ssrc_value = read_be32(&data[start + fci_offset]);
                  const unsigned seq_num = data[start + fci_offset + 4];
                  psfb << "0x" << std::hex << std::setw(8) << std::setfill('0') << ssrc_value
                       << ", " << std::dec << seq_num;
                  fci_offset += 8;
               }
            }
            psfb << " ) ";
            size_ = packet_end;
            break;
         }
         case 15: { // REMB
            //unsigned ssrc_value;
            psfb << " REMB ";
            size_ += length;
            break;
         }
         default:
            size_ += length;
            break;
         }
         psfb << " ] ";
         rtcp_ += psfb.str();
         rtcp_count++;
         break;
      }
      case 207: // XR
         length = ntohs(*(uint16_t*)&data[start + size_]) * 4; size_ += 2;
         size_ += length;
         rtcp_count++;
         break;
      default:
         if (rtcp_count > 0) {
            // Error - We have and RTCP packet but no RTCP payload
            reset();
            return;
         }
         break;
      }
      if (size <= size_) {
         //reset();
         return;
      }
   } while (rtcp_count);

}

realtime_transport_protocol::realtime_transport_protocol(const std::vector<uint8_t>& data, size_t start, size_t size)
   : application_layer::application_layer(start, size)
   , version_(0)
   , padding_(0)
   , padding_form_(PaddingForm::None)
   , extension_(0)
   , csrc_count_(0)
   , marker_(0)
   , payload_type_("")
   , seq_num_(0)
   , timestamp_(0)
   , ssrc_("")
   , payload_(nullptr)
   , payload_size_(0) {
  union {
    struct {
      uint8_t csrc_count : 4;
      uint8_t extension : 1;
      uint8_t padding : 1;
      uint8_t version : 2;
    } fields;
    uint8_t byte;
  } flags;
  union {
    struct {
      uint8_t plt : 7;
      uint8_t marker : 1;
    } fields;
    uint8_t byte;
  } plt_marker;

  size_ = 0;
  if (start > data.size() || size > data.size() - start || size <= 12) {
    reset();
    return;
  }
  flags.byte = data[start + size_++];
  version_ = flags.fields.version;
  if (version_ != 2) {
    reset();
    return;
  }
  plt_marker.byte = data[start + size_++];

  padding_ = flags.fields.padding;
  extension_ = flags.fields.extension;
  csrc_count_ = flags.fields.csrc_count;

  marker_ = plt_marker.fields.marker;
  int payload_type = plt_marker.fields.plt;
  payload_type_ = std::to_string((unsigned)payload_type);

  seq_num_ = read_be16(&data[start + size_]); size_ += 2;
  timestamp_ = read_be32(&data[start + size_]); size_ += 4;
  unsigned ssrc_value = read_be32(&data[start + size_]); size_ += 4;
  std::ostringstream ssrc;
  ssrc << "0x" << std::hex << std::setw(8) << std::setfill('0') << ssrc_value;
  ssrc_ = ssrc.str();

  if (size_ + static_cast<size_t>(csrc_count_) * 4 >= size) {
    reset();
    return;
  }
  for (int i = 0; i < (int)csrc_count_; i++) {
    csrc_[i] = read_be32(&data[start + size_]); size_ += 4;
  }

  //RFC-8285
  if (extension_) {
    if (size_ + 4 >= size) {
      reset();
      return;
    }
    magic_number_.one_byte = read_be16(&data[start + size_]); size_ += 2;
    extension_length_ = read_be16(&data[start + size_]); size_ += 2;
    extension_size_ = extension_length_ * 4;
    if ((size_ + extension_size_) >= size) {
      reset();
      return;
    }
    // one_byte holds the full 16-bit profile. The two-byte form is 0x1000
    // with the RFC 8285 application bits in the low nibble (0x1000..0x100F).
    const uint16_t extension_profile = magic_number_.one_byte;
    if (extension_profile == 0xBEDE) {
      extension_form_ = "one-byte";
      size_t offset = 0;
      while (offset < extension_size_) {
        const uint8_t header = data[start + size_ + offset];
        const uint8_t id = static_cast<uint8_t>((header >> 4) & 0x0F);
        if (id == 0) {
          offset += 1;
          continue;
        }
        if (id == 15) {
          break;
        }
        const size_t length = static_cast<size_t>(header & 0x0F) + 1u;
        if (offset + 1u + length > extension_size_) {
          break;
        }
        offset += 1u + length;
      }
      size_ += extension_size_;
    }
    else if ((extension_profile & 0xFFF0) == 0x1000) {
      extension_form_ = "two-byte";
      size_t offset = 0;
      while (offset < extension_size_) {
        const uint8_t id = data[start + size_ + offset];
        if (id == 0) {
          // Padding is a single zero byte. It must advance or the walk never ends.
          offset += 1;
          continue;
        }
        if (offset + 2 > extension_size_) {
          break;
        }
        const uint8_t length = data[start + size_ + offset + 1];
        if (offset + 2u + length > extension_size_) {
          break;
        }
        offset += 2u + length;
      }
      size_ += extension_size_;
    }
    else {
       size_ += extension_size_;
    }
  }

  payload_ = &data[start + size_];
  payload_size_ = size - size_; //size of application layer - size of application layer header (RTP header)

  if (padding_) {
    // RFC 3550: the last octet is the padding count, including itself.
    // A zero count, or a count past the end of the payload, is malformed.
    // Those packets keep their payload so a bad count is not a probe and
    // is not erased media. A count that covers the whole payload is a
    // padding-only bandwidth probe.
    padding_size_ = static_cast<int>(data[start + size - 1]);
    if (!global_options_.disable_media_generation) {
      if (padding_size_ <= 0 || padding_size_ > payload_size_) {
        padding_form_ = PaddingForm::Malformed;
      } else if (padding_size_ == payload_size_) {
        padding_form_ = PaddingForm::Probe;
        payload_size_ = 0;
      } else {
        padding_form_ = PaddingForm::Trailer;
        payload_size_ -= padding_size_;
      }
    }
  }
}

void realtime_transport_protocol::reset() {
  version_ = 0;
  padding_ = 0;
  padding_form_ = PaddingForm::None;
  padding_size_ = 0;
  extension_ = 0;
  extension_form_.clear();
  csrc_count_ = 0;
  marker_ = false;
  payload_type_.clear();
  seq_num_ = 0;
  timestamp_ = 0;
  ssrc_.clear();
  payload_ = nullptr;
  payload_size_ = 0;
}

void realtime_transport_control_protocol::reset() {
   rtcp_.clear();
}

///////////////////////////////////////////////////////////////////////

packet::packet(
     uint8_t* data
   , size_t size
   , size_t packet_no
   , int link_layer_type
)
   : data_(data, data + size) //Copy entire packet into data vector
   , packet_no_(packet_no)
   , link_layer_type_(link_layer_type)
   , link_layer_(NULL)
   , internet_layer_(NULL)
   , transport_layer_(NULL)
   , application_layer_(NULL)
   , is_duplicate_(false) {
   switch (link_layer_type_) {
   case DLT_LINUX_SLL:
      link_layer_.reset(new class linux_cooked_capture(data_, 0, data_.size()));
      break;
   case DLT_EN10MB:
      link_layer_.reset(new class ethernet_protocol(data_, 0, data_.size()));
      break;
   case DLT_RAW:
      return;
   case DLT_NULL:
      link_layer_.reset(new class null_loopback_protocol(data_, 0, data_.size()));
      break;
   default:
      return;
   }
   if ((link_layer_->protocol() == "IPv4") || (link_layer_->protocol() == "IPv6")) {
      //debug
      if (packet_no_ == 1391) {
         packet_no_ = packet_no_;
      }
      internet_layer_.reset(new class internet_protocol(data_, link_layer_->start() + link_layer_->size(), data_.size(), link_layer_->protocol()));
      std::shared_ptr<class internet_protocol> internet_protocol = dynamic_pointer_cast<class internet_protocol>(internet_layer_);
      if (internet_protocol->protocol() == "TCP") {
         transport_layer_.reset(new class transmission_control_protocol(data_, internet_layer_->start() + internet_layer_->size(), data_.size()));
         std::shared_ptr<class transmission_control_protocol> transmission_control_protocol = dynamic_pointer_cast<class transmission_control_protocol>(transport_layer_);

         //Only support TCP segments containing SIP
         if (!global_options_.ignore_sip_sdp_ && ((transport_layer_->port_src() == "5060") || (transport_layer_->port_dst() == "5060"))) {
            //Determine the application layer size since we are not parsing now.
           size_t size = data_.size() - (transport_layer_->start() + transport_layer_->size());

            //Create the layer but do not parse it as it is likely a segment.  Simply sets the layer's begin and end.  Reassmbling of segments not done here.
            application_layer_.reset(new class application_layer(transport_layer_->start() + transport_layer_->size(), size));
         }
      } else if (internet_protocol->protocol() == "UDP") {
         if (internet_protocol->more_fragments()) {
            //Determine the transport layer size since we are not parsing now.
           size_t size = data_.size() - (internet_layer_->start() + internet_layer_->size());

            //Create the layer but do not parse it as it is likely a segment.  Simply sets the layer's begin and end.  Reassmbling of segments not done here.
            transport_layer_.reset(new class transport_layer(internet_layer_->start() + internet_layer_->size(), size));
            return;
         }
         transport_layer_.reset(new class user_datagram_protocol(data_, internet_layer_->start() + internet_layer_->size(), data_.size()));
         if (!global_options_.ignore_sip_sdp_ && ((transport_layer_->port_src() == "5060") || (transport_layer_->port_dst() == "5060"))) {
            //Determine the application layer size.
           size_t size = data_.size() - (transport_layer_->start() + transport_layer_->size());

            application_layer_.reset(new class session_initiation_protocol(data_, transport_layer_->start() + transport_layer_->size(), size));
            std::shared_ptr<class session_initiation_protocol> session_initiation_protocol = dynamic_pointer_cast<class session_initiation_protocol>(application_layer_);
            if (!session_initiation_protocol->has_sdp()) {
               application_layer_.reset();
            }
         } else if (transport_layer_->port_dst() == "4789") { // VxLAN
            //Determine the application layer size.
           size_t size = data_.size() - (transport_layer_->start() + transport_layer_->size());

            application_layer_.reset(new class virtual_extensible_lan(data_, transport_layer_->start() + transport_layer_->size(), size, packet_no, link_layer_type));
            std::shared_ptr<class virtual_extensible_lan> virtual_extensible_lan = dynamic_pointer_cast<class virtual_extensible_lan>(application_layer_);
            if (!virtual_extensible_lan->vx_lan_network_id()) {
               application_layer_.reset();
            }
         } else {
            int port_src = stoi(transport_layer_->port_src());
            int port_dst = stoi(transport_layer_->port_dst());
            if ((global_options_.ignore_port_rules_ || ((port_src > 1023) && (port_src != 1985))) && (!(global_map_udp_port_filter_src_.count(transport_layer_->port_src()))) &&
                (global_options_.ignore_port_rules_ || ((port_dst > 1023) && (port_dst != 1985))) && (!(global_map_udp_port_filter_dst_.count(transport_layer_->port_dst())))) {
               union {
                  struct {
                     uint8_t csrc_count : 4;
                     uint8_t extension : 1;
                     uint8_t padding : 1;
                     uint8_t version : 2;
                  } rtp_fields;
                  struct {
                     uint8_t fmt : 5;
                     uint8_t padding : 1;
                     uint8_t version : 2;
                  } rtcp_fields;
                  uint8_t byte;
               } flags;
               union {
                  struct {
                     uint8_t plt : 7;
                     uint8_t marker : 1;
                  } fields;
                  uint8_t byte;
               } plt_marker_or_rtcp_id;

               flags.byte = data[transport_layer_->start() + transport_layer_->size()];
               if ((flags.rtp_fields.version != 2) && (flags.rtp_fields.version != 0)) {
                  application_layer_.reset();
                  return;
               }

               plt_marker_or_rtcp_id.byte = data[transport_layer_->start() + transport_layer_->size() + 1];
               bool is_rtcp;
               switch (plt_marker_or_rtcp_id.byte) {
               case 192: // FIR
               case 193: // NACK
               case 195: // IJ
               case 200: // SR
               case 201: // RR
               case 202: // SDES
               case 203: // BYE
               case 204: // APP
               case 205: // Transport layer FB message (RTPFB)
               case 206: // Payload-speciifc FB message (PSFB)
               case 207: // XR
                  is_rtcp = true;
                  break;
               default:
                  is_rtcp = false;
                  break;
               }

               //Determine the application layer size.
              size_t size = data_.size() - (transport_layer_->start() + transport_layer_->size());
               if (is_rtcp) {
                  application_layer_.reset(new class realtime_transport_control_protocol(data_, transport_layer_->start() + transport_layer_->size(), size));
               } else {
                  application_layer_.reset(new class realtime_transport_protocol(data_, transport_layer_->start() + transport_layer_->size(), size));
               }
            }
         }
      }
   }
}

void packet::transport_layer_process() {
   transport_layer_.reset(new class user_datagram_protocol(data_, internet_layer_->start() + internet_layer_->size(), data_.size()));
}

void packet::application_layer_process() {
   if (!global_options_.ignore_sip_sdp_ && ((transport_layer_->port_src() == "5060") || (transport_layer_->port_dst() == "5060"))) {
      //Determine the application layer size.
     size_t size = data_.size() - (transport_layer_->start() + transport_layer_->size());

      application_layer_.reset(new class session_initiation_protocol(data_, transport_layer_->start() + transport_layer_->size(), size));
      std::shared_ptr<class session_initiation_protocol> session_initiation_protocol = dynamic_pointer_cast<class session_initiation_protocol>(application_layer_);
      if (!session_initiation_protocol->has_sdp()) {
         application_layer_.reset();
      }
   } else {
      int port_src = stoi(transport_layer_->port_src());
      int port_dst = stoi(transport_layer_->port_dst());
      if ((global_options_.ignore_port_rules_ || ((port_src > 1023) && (port_src != 1985))) && (!(global_map_udp_port_filter_src_.count(transport_layer_->port_src()))) &&
         (global_options_.ignore_port_rules_ || ((port_dst > 1023) && (port_dst != 1985))) && (!(global_map_udp_port_filter_dst_.count(transport_layer_->port_dst())))) {
         //Determine the application layer size.
        size_t size = data_.size() - (transport_layer_->start() + transport_layer_->size());

         application_layer_.reset(new class realtime_transport_protocol(data_, transport_layer_->start() + transport_layer_->size(), size));
      }
   }
}

packet::~packet() {
   if (link_layer_) { link_layer_.reset(); }
   if (internet_layer_) { internet_layer_.reset(); }
   if (transport_layer_) { transport_layer_.reset(); }
   if (application_layer_) { application_layer_.reset(); }
   data_.clear();
}

std::shared_ptr<class linux_cooked_capture> packet::linux_cooked_capture() {
   if (link_layer_ && (link_layer_type_ == DLT_LINUX_SLL)) return dynamic_pointer_cast<class linux_cooked_capture>(link_layer_);
   return NULL;
}

std::shared_ptr<class ethernet_protocol> packet::ethernet_protocol() {
   if (link_layer_ && (link_layer_type_ == DLT_EN10MB)) return dynamic_pointer_cast<class ethernet_protocol>(link_layer_);
   return NULL;
}

std::shared_ptr<class null_loopback_protocol> packet::null_loopback_protocol() {
   if (link_layer_ && (link_layer_type_ == DLT_NULL)) return dynamic_pointer_cast<class null_loopback_protocol>(link_layer_);
   return NULL;
}

std::shared_ptr<class internet_protocol> packet::internet_protocol() {
   if (internet_layer_) return dynamic_pointer_cast<class internet_protocol>(internet_layer_);
   return NULL;
}

std::shared_ptr<class transmission_control_protocol> packet::transmission_control_protocol() {
   if (internet_protocol() && (internet_protocol()->protocol() == "TCP") && transport_layer_) return dynamic_pointer_cast<class transmission_control_protocol>(transport_layer_);
   return NULL;
}

std::shared_ptr<class user_datagram_protocol> packet::user_datagram_protocol() {
   if (internet_protocol() && (internet_protocol()->protocol() == "UDP") && transport_layer_) return dynamic_pointer_cast<class user_datagram_protocol>(transport_layer_);
   return NULL;
}

std::shared_ptr<class virtual_extensible_lan> packet::virtual_extensible_lan() {
   if (transport_layer_ && application_layer_) {
     if (transport_layer_->port_dst() == "4789") { // VxLAN
         return dynamic_pointer_cast<class virtual_extensible_lan>(application_layer_);
      }
   }
   return NULL;
}

std::shared_ptr<class session_initiation_protocol> packet::session_initiation_protocol() {
   if (transport_layer_ && application_layer_) {
      if (!global_options_.ignore_sip_sdp_ && ((transport_layer_->port_src() == "5060") || (transport_layer_->port_dst() == "5060"))) {
         return dynamic_pointer_cast<class session_initiation_protocol>(application_layer_);
      }
   }
   return NULL;
}

std::shared_ptr<class realtime_transport_protocol> packet::realtime_transport_protocol() {
   int port_src;
   int port_dst;

   if (user_datagram_protocol() && application_layer_) {
      port_src = stoi(user_datagram_protocol()->port_src());
      port_dst = stoi(user_datagram_protocol()->port_dst());

      //1985 - Cisco HSRP
      if ((global_options_.ignore_port_rules_ || ((port_src > 1023) && (port_src != 1985))) && (!(global_map_udp_port_filter_src_.count(user_datagram_protocol()->port_src()))) &&
          (global_options_.ignore_port_rules_ || ((port_dst > 1023) && (port_dst != 1985))) && (!(global_map_udp_port_filter_dst_.count(user_datagram_protocol()->port_dst())))) {
         return dynamic_pointer_cast<class realtime_transport_protocol>(application_layer_);
      }
   }
   return NULL;
}

std::shared_ptr<class realtime_transport_control_protocol> packet::realtime_transport_control_protocol() {
   int port_src;
   int port_dst;

   if (user_datagram_protocol() && application_layer_) {
      port_src = stoi(user_datagram_protocol()->port_src());
      port_dst = stoi(user_datagram_protocol()->port_dst());

      //1985 - Cisco HSRP
      if ((global_options_.ignore_port_rules_ || ((port_src > 1023) && (port_src != 1985))) && (!(global_map_udp_port_filter_src_.count(user_datagram_protocol()->port_src()))) &&
         (global_options_.ignore_port_rules_ || ((port_dst > 1023) && (port_dst != 1985))) && (!(global_map_udp_port_filter_dst_.count(user_datagram_protocol()->port_dst())))) {
         return dynamic_pointer_cast<class realtime_transport_control_protocol>(application_layer_);
      }
   }
   return NULL;
}

///////////////////////////////////////////////////////////////////////

/*
 * This function handles unsigned int (timestamp) wrap when getting the difference.
 */
int uint32_delta(uint32_t curr, uint32_t prev) {
   //Wrap case where curr is greater than prev
   if ((curr < 0x3fffffff) && (prev > 0xbfffffff)) {
      return (int)(curr + (0xffffffff - prev + 1));
   }
   //Wrap case where prev is greater than curr
   else if ((prev < 0x3fffffff) && (curr > 0xbfffffff)) {
      return -((int)(prev + (0xffffffff - curr + 1)));
   }
   //Non-wrap case where curr is greater than prev or vice versa
   else {
      return (int)(curr - prev);
   }
}

/*
 * This function handles unsigned short (sequence number) wrap when getting the difference.
 */
short uint16_delta(uint16_t curr, uint16_t prev) {
   //Wrap case where new is greater than old
   if ((curr < 0x3fff) && (prev > 0xbfff)) {
      return (short)(curr + (0xffff - prev + 1));
   }
   //Wrap case where old is greater than new
   if ((prev < 0x3fff) && (curr > 0xbfff)) {
      return -((short)(prev + (0xffff - curr + 1)));
   }
   //Non-wrap case where new is greater than old or vice versa
   else {
      return (short)(curr - prev);
   }
}
