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

//TBD - Handle case where SDP indicates use of well known ports.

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

// TBD - Split into V4 and V6
internet_protocol::internet_protocol(const std::vector<uint8_t>& data, size_t start, size_t size, std::string mode)
   : internet_layer::internet_layer(start, size) {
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
    size_ += 6;  // TBD - Ignore for now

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

    size_ += 1;  // TBD - Ignore for now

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

   sequence_number_ = ntohl(*(unsigned long*)&data[start + size_]); size_ += 4;
   acknowledgment_number_ = ntohl(*(unsigned long*)&data[start + size_]); size_ += 4;
   misc_.bytes = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
   window_ = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
   checksum_ = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
   urgent_pointer_ = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;

   //TBD Parse remaining TCP bytes and increment size_ accordingly.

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
  size_t start = packet->transport_layer()->start();

   for (auto it = packets_.begin(); it != packets_.end(); ) {
      if ((*it)->internet_protocol()->identification() == packet->internet_protocol()->identification()) {
         //TBD - Handle case where packets inserted out of order.
         //Insert fragmented payload after packet's internet layer.
         packet->insert(start, (*it)->begin() + (*it)->transport_layer()->start(), (*it)->end());
         start += (*it)->transport_layer()->size(); //TBD - Should be remaining size (transport layer + application layer).
         it = packets_.erase(it);
      } else {
         it++;
      }
   }
   return true;
}

bool segmented_packet_list::get(std::shared_ptr<packet> packet) {
  size_t start = packet->application_layer()->start();

   //Remove the TCP payload for this packet, will be replaced with reassembled payload segments.
   for (auto it = packets_.begin(); it != packets_.end(); ) {
      if (
         ((*it)->transmission_control_protocol()->port_src() == packet->transmission_control_protocol()->port_src()) &&
         ((*it)->transmission_control_protocol()->port_dst() == packet->transmission_control_protocol()->port_dst())
         ) {
         //TBD - Handle case where packets inserted out of order.
         //Insert segmented payload after packet's transport layer.
         packet->insert(start, (*it)->begin() + (*it)->application_layer()->start(), (*it)->end());
         start += (*it)->application_layer()->size();
         it = packets_.erase(it);
      } else {
         it++;
      }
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
   // TBD - Required for VxLAN support
   //packet_ = new class packet(&data[size_], size - size_, packet_no, link_layer_type);
}

media_port::media_port(const std::string& port)
   : port_(port) {
}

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

   request_line_ = remaining.substr(0, remaining.find_first_of("\r\n"));
   if (request_line_.length() >= remaining.length()) {
      reset();
      return;
   }
   remaining = remaining.substr(request_line_.length() + 1);
   if (request_line_.empty()) {
      reset();
      return;
   }
   if ((std::string::npos == request_line_.find("INVITE")) && (std::string::npos == request_line_.find("PRACK")) && (std::string::npos == request_line_.find("200 OK"))) {
      reset();
      return;
   }

   remaining = remaining.substr(remaining.find_first_not_of("\r\n"));
   if (remaining.empty()) {
      reset();
      return;
   }

   if (std::string::npos != (pos_beg = remaining.find("From:"))) {
      pos_beg = remaining.find("sip:", pos_beg);
      pos_end = remaining.find_first_of(">;\r\n", pos_beg);
      if (std::string::npos == pos_end) {
         from_ = remaining.substr(pos_beg);
      } else {
         from_ = remaining.substr(pos_beg, pos_end - pos_beg);
      }
   }

   if (std::string::npos != (pos_beg = remaining.find("To:"))) {
      pos_beg = remaining.find("sip:", pos_beg);
      pos_end = remaining.find_first_of(">;\r\n", pos_beg);
      if (std::string::npos == pos_end) {
         to_ = remaining.substr(pos_beg);
      } else {
         to_ = remaining.substr(pos_beg, pos_end - pos_beg);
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
      pos_beg += 2; // for the "4 " or the "6 "
      pos_end = remaining.find_first_of("\r\n", pos_beg);
      if (std::string::npos == pos_end) {
         connection_address_ = remaining.substr(pos_beg);
      } else {
         connection_address_ = remaining.substr(pos_beg, pos_end - pos_beg);
      }
   }

   // TBD - Could make this a while loop looking for all "m="
   if (std::string::npos != (pos_beg = remaining.find("m=audio"))) {
      pos_end = remaining.find_first_of("\r\n", pos_beg);
     std::string description = remaining.substr(pos_beg, pos_end - pos_beg);
      parse_media_description(description);
      remaining = remaining.substr(pos_end);

      if (std::string::npos != (pos_beg = remaining.find("a=rtcp:"))) {
         pos_beg = remaining.find_first_of("0123456789", pos_beg);
         pos_end = remaining.find_first_not_of("0123456789", pos_beg);
         if (std::string::npos == pos_end) {
            map_media_type_control_port_["audio"] = remaining.substr(pos_beg);
         } else {
            map_media_type_control_port_["audio"] = remaining.substr(pos_beg, pos_end - pos_beg);
         }
      } else if (std::string::npos != (pos_beg = remaining.find("a=rtcp-mux"))) {
         map_port_rtcp_mux_[map_media_type_port_["audio"]] = true;
         map_media_type_control_port_["audio"] = map_media_type_port_["audio"];
      }
   }
   if (std::string::npos != (pos_beg = remaining.find("m=video"))) {
      pos_end = remaining.find_first_of("\r\n", pos_beg);
     std::string description = remaining.substr(pos_beg, pos_end - pos_beg);
      parse_media_description(description);
      remaining = remaining.substr(pos_end);

      if (std::string::npos != (pos_beg = remaining.find("a=rtcp:"))) {
         pos_beg = remaining.find_first_of("0123456789", pos_beg);
         pos_end = remaining.find_first_not_of("0123456789", pos_beg);
         if (std::string::npos == pos_end) {
            map_media_type_control_port_["video"] = remaining.substr(pos_beg);
         } else {
            map_media_type_control_port_["video"] = remaining.substr(pos_beg, pos_end - pos_beg);
         }
      } else if (std::string::npos != (pos_beg = remaining.find("a=rtcp-mux"))) {
         map_port_rtcp_mux_[map_media_type_port_["video"]] = true;
         map_media_type_control_port_["video"] = map_media_type_port_["video"];
      }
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
   pos_end = media_description.find_first_not_of("0123456789", pos_beg);
   if (std::string::npos == pos_end) {
      //media port with no payload types??
      port = media_description.substr(pos_beg);
      map_media_type_port_[media_type] = port;
      map_port_media_type_[port] = media_type;
   } else {
      port = media_description.substr(pos_beg, pos_end - pos_beg);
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
  std::string sdp_remaining;
   size_t pos = 0;

   //Parse for "m=" and extract media info
   sdp_remaining = session_initiation_protocol_;
   while (std::string::npos != (pos = sdp_remaining.find("m="))) {
      size_t pos_beg = pos;
      size_t pos_end = 0;
      pos_end = sdp_remaining.find_first_of("\r\n", pos_beg);
     std::string description = sdp_remaining.substr(pos_beg, pos_end - pos_beg);
      sdp_remaining = sdp_remaining.substr(pos_end);
     std::string media_type;
      if (std::string::npos != description.find("m=audio")) media_type = "audio";
      if (std::string::npos != description.find("m=video")) media_type = "video";
      if (media_type.empty()) {
         continue;  // unknown media type
      }
      parse_media_description(description);

      //Find and parse all "a=" and build payload codec map until npos or next "m=" is found.
      while (std::string::npos != (pos = sdp_remaining.find("a=")) && (sdp_remaining.find("m=") != 0)) {
         size_t pos_beg = pos + 2;
         size_t pos_end = sdp_remaining.find(":", pos_beg);

        std::string type = sdp_remaining.substr(pos_beg, pos_end - pos_beg);
         if (type == "rtpmap") {
           std::string payload_type;
           std::string codec;
           std::string rtpmap_codec;
           std::string rtpmap_rate;
           std::string rtpmap_channels;

            sdp_remaining = sdp_remaining.substr(pos);
            sdp_remaining = sdp_remaining.substr(sdp_remaining.find_first_of("0123456789"));
            payload_type = sdp_remaining.substr(0, sdp_remaining.find_first_not_of("0123456789"));
            sdp_remaining = sdp_remaining.substr(payload_type.length() + 1);

            rtpmap_codec = sdp_remaining.substr(0, sdp_remaining.find_first_of(" /\r\n"));
            sdp_remaining = sdp_remaining.substr(rtpmap_codec.length() + 1);
            rtpmap_rate = sdp_remaining.substr(0, sdp_remaining.find_first_of(" /\r\n"));
            sdp_remaining = sdp_remaining.substr(rtpmap_rate.length() + 1);
            rtpmap_channels = sdp_remaining.substr(0, sdp_remaining.find_first_of(" /\r\n"));
            sdp_remaining = sdp_remaining.substr(rtpmap_channels.length() + 1);
            //EVS Kapanga hack - They offer EVS/-1 when it should be EVS/16000
            if (rtpmap_codec == "EVS") {
               if (rtpmap_rate == "-1") rtpmap_rate = "16000";
            }
            codec = rtpmap_codec + "/" + rtpmap_rate;

            map_port_payload_type_codec[map_media_type_port_[media_type]][payload_type] = codec;
            if (!rtpmap_channels.empty()) map_payload_type_options[media_type][payload_type]["rtpmap_channels"] = rtpmap_channels;
            //For EVS sample rate and channnels are taken from rtpmap values
            if (rtpmap_codec == "EVS") {
               if (!rtpmap_rate.empty()) map_payload_type_options[media_type][payload_type]["sample_rate"] = rtpmap_rate;
               if (!rtpmap_channels.empty()) map_payload_type_options[media_type][payload_type]["channels"] = rtpmap_channels;
            }
            global_map_port_payload_type_codec_[map_media_type_port_[media_type]][payload_type] = codec;
         } else if (type == "fmtp") {
           std::string fmtp_remaining;
            size_t fmtp_pos = 0;
           std::string payload_type;
           std::string codec;

            fmtp_remaining = sdp_remaining.substr(pos);
            fmtp_remaining = fmtp_remaining.substr(0, fmtp_remaining.find_first_of("\r\n"));
            sdp_remaining = sdp_remaining.substr(pos + fmtp_remaining.length() + 2);

            fmtp_remaining = fmtp_remaining.substr(fmtp_remaining.find_first_of("0123456789"));

            payload_type = fmtp_remaining.substr(0, fmtp_remaining.find_first_of(" "));
            fmtp_remaining = fmtp_remaining.substr(payload_type.length() + 1);

            codec = map_port_payload_type_codec[map_media_type_port_[media_type]][payload_type];

            //Parse all attribute and place in options map
            while (std::string::npos != (fmtp_pos = fmtp_remaining.find("="))) {
              std::string option;
              std::string value;

               option = fmtp_remaining.substr(0, fmtp_remaining.find_first_of("="));
               // trim leading spaces
               size_t startpos = option.find_first_not_of(" \t");
               if (std::string::npos != startpos) {
                  option = option.substr(startpos);
               }
               fmtp_remaining = fmtp_remaining.substr(fmtp_pos + 1);

               fmtp_pos = fmtp_remaining.find(";");
               value = fmtp_remaining.substr(0, fmtp_remaining.find_first_of(";"));
               fmtp_remaining = fmtp_remaining.substr(fmtp_pos + 1);
               map_payload_type_options[media_type][payload_type][option] = value;
            }
         } else {
           std::string remaining;
            remaining = sdp_remaining.substr(pos);
            remaining = remaining.substr(0, remaining.find_first_of("\r\n"));
            sdp_remaining = sdp_remaining.substr(pos + remaining.length() + 2);
         }
      }
   }
   return;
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
            unsigned ssrc_value;
            uint8_t seq_num;
            psfb << " FIR ( ";
            // TBD - Can be multiple FCI per FIR
            ssrc_value = ntohl(*(unsigned*)&data[start + size_]); size_ += 4;
            psfb << "0x" << std::hex << std::setw(8) << std::setfill('0') << ssrc_value << ", ";
            seq_num = data[start + size_]; size_ += 4;
            psfb << std::dec << seq_num << " ) ";
            //size_ += length;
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
   , extension_(0)
   , csrc_count_(0)
   , marker_(0)
   , payload_type_("")
   , seq_num_(0)
   , timestamp_(0)
   , ssrc_("") {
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
  flags.byte = data[start + size_++];
  version_ = flags.fields.version;
  //if ((version_ != 2) && (version_ != 0))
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

  seq_num_ = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
  if (size_ >= size) {
    //Invalid / malformed RTP packet  (TBD - RTCP?)
    reset();
    return;
  }
  timestamp_ = ntohl(*(unsigned*)&data[start + size_]); size_ += 4;
  if (size_ >= size) {
    //Invalid / malformed RTP packet  (TBD - RTCP?)
    reset();
    return;
  }
  unsigned ssrc_value = ntohl(*(unsigned*)&data[start + size_]); size_ += 4;
     std::ostringstream ssrc;
  ssrc << "0x" << std::hex << std::setw(8) << std::setfill('0') << ssrc_value;
  ssrc_ = ssrc.str();
  if (size_ >= size) {
    //Invalid / malformed RTP packet  (TBD - RTCP?)
    reset();
    return;
  }

  for (int i = 0; i < (int)csrc_count_; i++) {
    csrc_[i] = ntohl(*(unsigned*)&data[start + size_]); size_ += 4;
    if (size_ >= size)
    {
      //Invalid / malformed RTP packet  (TBD - RTCP?)
      reset();
      return;
    }
  }

  //RFC-5285
  if (extension_) {
    magic_number_.one_byte = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
    if (size_ >= size)
    {
      //Invalid / malformed RTP packet
      reset();
      return;
    }
    extension_length_ = ntohs(*(uint16_t*)&data[start + size_]); size_ += 2;
    extension_size_ = extension_length_ * 4; //Each extension is 4 bytes
    if ((size_ + extension_size_) >= size) {
      //Invalid / malformed RTP packet
      reset();
      return;
    }
    ///////////////////////////////////////////////////////////
    // TBD - Parse header extension(s)
    ///////////////////////////////////////////////////////////
    if (magic_number_.one_byte == 0xBEDE) { //magic word for one byte header
      size_t size = 0;
      for (int i = extension_size_; i > 1; ) {
        int length;
        union {
          struct {
            uint8_t length : 4;
            uint8_t id : 4;
          } fields;
          uint8_t header;
        } one_byte;
        one_byte.header = data[start + size_ + size];
        if (one_byte.fields.id == 0) {
          //padding
          i--;
          continue;
        }
        //Data
        length = (one_byte.fields.length + 1);
        size += length + 1;
        i -= length + 1;
      }
      size_ += extension_size_;
    }
  else if (magic_number_.two_byte.value == 0x100) {
      size_t size = 0;
      for (int i = extension_size_; i > 2; ) {
          int length;
          union {
             struct {
                uint16_t id : 8;
                uint16_t length : 8;
             } fields;
             uint16_t header;
          } two_byte;

          two_byte.header = ntohs(*(uint16_t*)&data[start + size_ + size]);
          if (two_byte.fields.id == 0) continue; //padding
          length = (two_byte.fields.length + 1);
         size += length + 2;
         i -= length + 2;
       }
      size_ += extension_size_;
    }
    else {
       //Unknown header extension magic number
       //Skip past the header extension data
       size_ += extension_size_;
    }
    if (size_ >= size) {
       //Invalid / malformed RTP packet
       reset();
       return;
    }
  }

  payload_ = &data[start + size_];
  payload_size_ = size - size_; //size of application layer - size of application layer header (RTP header)

  if (padding_) {
    // Padding count is last byte of payload.
    padding_size_ = static_cast<int>(data[start + size - 1]);
    // Don't adjust payload size in case packet is encrypted, padding count is invalid.
    if (!global_options_.disable_media_generation) {
       if (padding_size_ > 0) {
          payload_size_ -= padding_size_;
          if (payload_size_ <= 0) {
             payload_size_ = 0; // All padding
          } else if (payload_size_ == 3) {
             payload_size_ = payload_size_; // MALFORMED
          }
       } else {
          payload_size_ = payload_size_; // MALFORMED
       }
    }
  }
}

void realtime_transport_protocol::reset() {
  version_ = 0;
  padding_ = 0;
  extension_ = 0;
  csrc_count_ = 0;
  marker_ = false;
  payload_type_.clear();
  seq_num_ = 0;
  timestamp_ = 0;
  ssrc_.clear();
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
