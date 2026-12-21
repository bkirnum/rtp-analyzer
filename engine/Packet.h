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
#include <set>


class media_port {
  public:
  media_port(const std::string& port);
  virtual ~media_port() {};

  std::string GetPort() { return port_; };
  void SetPort(const std::string& port) { port_ = port; };

protected:
  std::string port_;
};


class layer {
public:
  layer(size_t start, size_t size) : start_(start), size_(size) {};
  virtual ~layer() {};
  size_t start() { return start_; };
  size_t size() { return size_; };
protected:
  size_t start_; //Offset from the start of the data vector for this layer.
  size_t size_;  //Size of this layer.
};

class link_layer : public layer {
public:
  link_layer(size_t start, size_t size) : layer::layer(start, size) { };
  virtual ~link_layer() {};

  virtual std::string& source() { return source_; };
  virtual std::string& protocol() { return protocol_; };

protected:
  std::string source_;
  std::string protocol_;
};

class linux_cooked_capture : public link_layer {
public:
  linux_cooked_capture(const std::vector<uint8_t>& data, size_t start, size_t size);
  virtual ~linux_cooked_capture() {};

protected:
  uint16_t packet_type_;
  uint16_t address_type_;
  uint16_t address_length_;
private:
  uint16_t unused_;
};


class ethernet_protocol : public link_layer {
public:
  ethernet_protocol(const std::vector<uint8_t>& data, size_t start, size_t size);
  virtual ~ethernet_protocol() {};

  std::string  destination() { return destination_; }

protected:
  std::string destination_;
};


class null_loopback_protocol : public link_layer {
public:
  null_loopback_protocol(const std::vector<uint8_t>& data, size_t start, size_t size);
  virtual ~null_loopback_protocol() {};

  std::string  family() { return family_; }

protected:
  std::string family_;
};


#define ICMP 1
#define TCP 6
#define UDP 17

class internet_layer : public layer {
public:
  internet_layer(size_t start, size_t size) : layer::layer(start, size) { };
  virtual ~internet_layer() {};
};


class internet_protocol : public internet_layer {
public:
  internet_protocol(const std::vector<uint8_t>& data, size_t start, size_t size, std::string mode);
  virtual ~internet_protocol();

  uint8_t version() {
    return version_;
  };
  uint8_t header_length() {
    return header_length_;
  };
  uint8_t differentiated_services() {
    return differentiated_services_;
  };
  uint16_t total_length() {
    return total_length_;
  };
  uint16_t identification() {
    return identification_;
  };
  bool fragmented() {
    return fragmented_;
  };
  bool more_fragments() {
    return more_fragments_;
  };
  uint16_t fragment_offset() {
    return fragment_offset_;
  };
  uint8_t time_to_live() {
    return time_to_live_;
  };
  std::string& protocol() {
    return protocol_;
  };
  uint16_t header_checksum() {
    return header_checksum_;
  };
  std::string& ip_address_src() {
    return address_src_;
  };
  std::string& ip_address_dst() {
    return address_dst_;
  };
  bool checksum_valid() {
    return checksum_valid_;
  };
  void verify_checksum(const std::vector<uint8_t>& data);

protected:
  uint8_t  version_;
  uint8_t  header_length_;
  uint8_t  differentiated_services_;
  uint16_t total_length_;
  uint16_t identification_;
  bool     fragmented_;
  bool     more_fragments_;
  uint16_t fragment_offset_;
  uint8_t  time_to_live_;
  std::string protocol_;
  uint16_t header_checksum_;
  std::string address_src_;
  std::string address_dst_;

  bool        checksum_valid_;
};


class transport_layer : public layer {
public:
  transport_layer(size_t start, size_t size) : layer::layer(start, size), port_src_(""), port_dst_(""), length_(0), checksum_(0) {
  }; //For IP fragmentation
  virtual ~transport_layer() {};

  virtual std::string& port_src() {
    return port_src_;
  };
  virtual std::string& port_dst() {
    return port_dst_;
  };
  uint16_t length() {
    return length_;
  };
  uint16_t checksum() {
    return checksum_;
  };

protected:
  std::string port_src_;
  std::string port_dst_;
  uint16_t length_;
  uint16_t checksum_;
};


class transmission_control_protocol : public transport_layer
{
public:
  transmission_control_protocol(const std::vector<uint8_t>& data, size_t start, size_t size);
  virtual ~transmission_control_protocol() {};

  unsigned long sequence_number() {
    return sequence_number_;
  };
  unsigned long acknowledgment_number() {
    return acknowledgment_number_;
  };
  bool push() {
    return (misc_.bits.PSH == 1);
  };
  bool acknowledge() {
    return (misc_.bits.ACK == 1);
  };
protected:
  unsigned long sequence_number_;
  unsigned long acknowledgment_number_;

  union {
    struct {
      uint16_t FIN : 1;
      uint16_t SYN : 1;
      uint16_t RST : 1;
      uint16_t PSH : 1;
      uint16_t ACK : 1;
      uint16_t URG : 1;
      uint16_t ECE : 1;
      uint16_t CWR : 1;
      uint16_t NS : 1;
      uint16_t reserved : 3;
      uint16_t data_offset : 4; //Header length count of 4 bytes (32 bits)
    } bits;
    uint16_t bytes;
  } misc_;
  uint16_t window_;
  uint16_t urgent_pointer_;
};


class user_datagram_protocol : public transport_layer {
public:
  user_datagram_protocol(const std::vector<uint8_t>& data, size_t start, size_t size);
  virtual ~user_datagram_protocol() {};
};


class application_layer : public layer {
public:
  application_layer(size_t start, size_t size) : layer::layer(start, size) { }; //For TCP segmentation
  virtual ~application_layer() {};

protected:
  std::map<std::string, std::string> map_media_type_port_;   // ["audio", "video"] = "port"
  std::map<std::string, std::string> map_port_media_type_;   // ["port"] = "audio", "video", "none"
  std::map<std::string, std::string> map_media_type_control_port_; // ["audio", "video"] = "port"
  std::map<std::string, bool> map_port_rtcp_mux_;   // ["port"] = true / false
  std::map<std::string, bool> map_port_encrypted_;  // ["port"] = true / false

public:
  std::map<std::string, std::string> map_port_media_type() { return map_port_media_type_; }
  std::map<std::string, bool> map_port_encrypted() { return map_port_encrypted_; }
};


class packet;

class virtual_extensible_lan : public application_layer {
public:
  virtual_extensible_lan(
     const std::vector<uint8_t>& data
   , size_t   start
   , size_t   size
   , unsigned packet_no
   , int      link_layer_type
  );

  bool gbp_extension() { return gbp_extension_; }
  bool vx_lan_network_id() { return vx_lan_network_id_; }
  bool dont_learn() { return dont_learn_; }
  bool policy_applied() { return policy_applied_; }

  unsigned group_policy_id() { return group_policy_id_; }
  unsigned vx_lan_network_identifier() { return vx_lan_network_identifier_; }


protected:
  bool gbp_extension_;
  bool vx_lan_network_id_;
  bool dont_learn_;
  bool policy_applied_;

  unsigned group_policy_id_;
  unsigned vx_lan_network_identifier_;

public:
  std::shared_ptr<class packet> packet();
protected:
  std::shared_ptr<class packet> packet_;
};


class session_initiation_protocol : public application_layer {
public:
  session_initiation_protocol(const std::vector<uint8_t>& data, size_t start, size_t size);
  virtual ~session_initiation_protocol() {};

  bool RequestINVITE() { return (std::string::npos != request_line_.find("INVITE")); }
  bool RequestPRACK() { return (std::string::npos != request_line_.find("PRACK")); }
  bool Status200_OK() { return (std::string::npos != request_line_.find("200 OK")); }

  bool has_sdp() { return has_sdp_; }
protected:
  bool has_sdp_;
  std::string session_initiation_protocol_;
  std::string request_line_;
public:
  void codec_info(std::map<std::string, std::map<std::string, std::string>>& map_port_payload_type_codec, std::map<std::string, std::map<std::string, std::map<std::string, std::string>>>& map_payload_type_options);
  // port -> payload type -> rtpmap encoding parameters (the optional third field).
  const std::map<std::string, std::map<std::string, std::string>>& rtpmap_parameters() const { return rtpmap_parameters_; }
private:
  void parse_media_description(const std::string& media_description);
  std::map<std::string, std::map<std::string, std::string>> rtpmap_parameters_;

public:
  std::string& sip_sdp() { return session_initiation_protocol_; }
  std::string& From() { return from_; }
  std::string& To() { return to_; }
  std::string& CallID() { return call_id_; }
  std::string& ContentType() { return content_type_; }
  std::string& ConnectionAddress() { return connection_address_; }
  std::string media_port(const std::string& type);
  std::string control_port(const std::string& type);
  bool port_rtcp_mux(const std::string& port);
  bool port_encrypted(const std::string& port);

protected:
  std::string from_;
  std::string to_;
  std::string call_id_;
  std::string content_type_;
  std::string connection_address_;

  std::map <std::string, std::set<std::string>> map_port_payload_types_;

  void reset();
};


enum class PaddingForm {
  None,
  Probe,
  Trailer,
  Malformed,
};

inline constexpr const char* padding_form_name(PaddingForm form) {
  switch (form) {
    case PaddingForm::None: return "";
    case PaddingForm::Probe: return "probe";
    case PaddingForm::Trailer: return "trailer";
    case PaddingForm::Malformed: return "malformed";
  }
  std::abort();
}

class realtime_transport_protocol : public application_layer {
public:
  realtime_transport_protocol(const std::vector<uint8_t>& data, size_t start, size_t size);
  virtual ~realtime_transport_protocol() {};

  uint8_t  version() { return version_; };
  bool           padding() { return padding_; };
  PaddingForm    padding_form() const { return padding_form_; };
  bool           extension() { return extension_; };
  // "one-byte", "two-byte", or empty when the profile was not recognized.
  const std::string& extension_form() const { return extension_form_; };
  unsigned   csrc() { return csrc_[0]; };//TBD
  bool           marker() { return marker_; };
  std::string         payload_type() { return payload_type_; };
  uint16_t seq_num() { return seq_num_; };
  unsigned   timestamp() { return timestamp_; };
  std::string         ssrc() { return ssrc_; };

protected:
  uint8_t  version_;
  bool           padding_;
  PaddingForm    padding_form_ = PaddingForm::None;
  bool           extension_;
  std::string    extension_form_;
  unsigned   csrc_count_;
  unsigned   csrc_[0xff];
  bool           marker_;
  std::string         payload_type_;
  uint16_t seq_num_;
  unsigned   timestamp_;
  std::string         ssrc_;

  union {
    struct {
      uint16_t value : 12;
      uint16_t app_bits : 4;
    } two_byte;
    uint16_t one_byte;
  } magic_number_; //Extension ID
  uint16_t     extension_length_;
  unsigned extension_size_;

public:
  const uint8_t* payload() const { return payload_; };
  uint16_t       payload_size() const { return (uint16_t)(payload_size_); };

protected:
  const uint8_t* payload_;
  int                  payload_size_;

public:
  int                  padding_size() const { return padding_size_; };
protected:
  int                  padding_size_ = 0;

  void reset();
};

#if 0
class realtime_transport_control_protocol_payload : public application_layer {
public:
  realtime_transport_control_protocol_payload(const std::vector<uint8_t>& data, size_t start, size_t size);
  virtual ~realtime_transport_control_protocol_payload() {};

  uint8_t  version() { return version_; };
  bool           padding() { return padding_; };

  std::string         packet_type() { return packet_type_; };
  unsigned   length() { return length_; };

protected:
  uint8_t  version_;
  bool           padding_;

  std::string         packet_type_;
  unsigned   length_;
};

/*
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|V=2|P|    RC   |   PT=SR=200   |             length            | header
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         SSRC of sender                        |
+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
|              NTP timestamp, most significant word             | sender
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ info
|             NTP timestamp, least significant word             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         RTP timestamp                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     sender's packet count                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      sender's octet count                     |
+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
|                 SSRC_1 (SSRC of first source)                 | report
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ block
| fraction lost |       cumulative number of packets lost       |   1
-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           extended highest sequence number received           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      interarrival jitter                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         last SR (LSR)                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   delay since last SR (DLSR)                  |
+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
|                 SSRC_2 (SSRC of second source)                | report
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ block
:                               ...                             :   2
+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
|                  profile-specific extensions                  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
*/
class sender_report : public realtime_transport_control_protocol_payload {

public:
  std::string         ssrc_sender() { return ssrc_sender_; };

protected:
  std::string         ssrc_sender_;
};

/*
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|V=2|P|    RC   |   PT=RR=201   |             length            | header
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     SSRC of packet sender                     |
+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
|                 SSRC_1 (SSRC of first source)                 | report
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ block
| fraction lost |       cumulative number of packets lost       |   1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           extended highest sequence number received           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      interarrival jitter                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         last SR (LSR)                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   delay since last SR (DLSR)                  |
+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
|                 SSRC_2 (SSRC of second source)                | report
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ block
:                               ...                             :   2
+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
|                  profile-specific extensions                  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
*/
class receiver_report : public realtime_transport_control_protocol_payload {

public:
  std::string         ssrc_receiver() { return ssrc_receiver_; };

protected:
  std::string         ssrc_receiver_;
};

/*
0                   1                   2                   3
0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|V=2|P| FMT=CCFB |   PT = 205   |          length               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                  SSRC of packet sender                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                  SSRC of 1st media source                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          begin_seq            |             end_seq           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|L|ECN|  Arrival time offset    | ...                           .
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
.                                                               .
.                                                               .
.                                                               .
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                  SSRC of nth media source                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          begin_seq            |             end_seq           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|L|ECN|  Arrival time offset    | ...                           |
.                                                               .
.                                                               .
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                 Report Timestamp (32bits)                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
*/
class congestion_control_feedback_packet {

public:
  std::string         ssrc_source() { return ssrc_source_; };

protected:
  std::string         ssrc_source_;
};

class generic_feedback : public realtime_transport_control_protocol_payload {

public:
  std::string         ssrc_sender() { return ssrc_sender_; };
  unsigned   report_timestamp() { return report_timestamp_; };

protected:
  std::string         ssrc_sender_;
  std::list<congestion_control_feedback_packet> congestion_control_feedback_packets_;
  unsigned   report_timestamp_;
};

/*
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|V=2|P|    SC   |  PT=SDES=202  |             length            | header
+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
|                          SSRC/CSRC_1                          | chunk
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+   1
|                           SDES items                          |
|                              ...                              |
+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
|                          SSRC/CSRC_2                          | chunk
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+   2
|                           SDES items                          |
|                              ...                              |
+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
*/
class source_description_chunk {

};

class source_description : public realtime_transport_control_protocol_payload {
public:
  unsigned   source_count() { return source_count_; };

protected:
  unsigned   source_count_;

  std::list<source_description_chunk*> source_description_chunks_;
};
#endif

class realtime_transport_control_protocol : public application_layer {
public:
  realtime_transport_control_protocol(const std::vector<uint8_t>& data, size_t start, size_t size);
  virtual ~realtime_transport_control_protocol() {};

  const uint8_t* payload() const { return payload_; };
  uint16_t       payload_size() const { return (uint16_t)(payload_size_); };

protected:
  const uint8_t* payload_;
  int                  payload_size_;

  void reset();

  std::string         rtcp_;
public:
  std::string         rtcp() { return rtcp_; };
};


struct telephone_event {
  uint8_t event_id;
  struct {
    uint8_t volume : 6;
    uint8_t reserved : 1;
    uint8_t end_of_event : 1;
  };
  uint16_t duration;
};


class packet {
public:
  packet(
     uint8_t* data
   , size_t   size
   , size_t   packet_no
   , int      link_layer_type
  );
  virtual ~packet();

  std::string network_time() { return network_time_; };
  size_t packet_no() { return packet_no_; };
  size_t size() { return data_.size(); };
	uint8_t* data() { return (data_.size() ? &data_[0] : NULL); };
  std::vector<uint8_t>::iterator begin() { return data_.begin(); };
  std::vector<uint8_t>::iterator end() { return data_.end(); };
  void insert(size_t start, std::vector<uint8_t>::iterator begin, std::vector<uint8_t>::iterator end) {
    data_.insert(data_.begin() + start, begin, end);
  };
protected:
  std::vector<uint8_t> data_;

  std::string   network_time_;
  size_t   packet_no_;
  int      link_layer_type_;

public:
  std::shared_ptr<class link_layer> link_layer() { return link_layer_; };
  std::shared_ptr<class internet_layer> internet_layer() { return internet_layer_; };
  std::shared_ptr<class transport_layer> transport_layer() { return transport_layer_; };
  std::shared_ptr<class application_layer> application_layer() { return application_layer_; };

protected:
  std::shared_ptr<class link_layer> link_layer_;
  std::shared_ptr<class internet_layer> internet_layer_;
  std::shared_ptr<class transport_layer> transport_layer_;
  std::shared_ptr<class application_layer> application_layer_;

//Helper methods
public:
  std::shared_ptr<class linux_cooked_capture> linux_cooked_capture();
  std::shared_ptr<class ethernet_protocol> ethernet_protocol();
  std::shared_ptr<class null_loopback_protocol> null_loopback_protocol();
  std::shared_ptr<class internet_protocol> internet_protocol();
  std::shared_ptr<class transmission_control_protocol> transmission_control_protocol();
  std::shared_ptr<class user_datagram_protocol> user_datagram_protocol();
  std::shared_ptr<class virtual_extensible_lan> virtual_extensible_lan();
  std::shared_ptr<class session_initiation_protocol> session_initiation_protocol();
  std::shared_ptr<class realtime_transport_protocol> realtime_transport_protocol();
  std::shared_ptr<class realtime_transport_control_protocol> realtime_transport_control_protocol();

  void application_layer_process();
  void transport_layer_process();

protected:
  bool is_duplicate_;
public:
  bool is_duplicate() { return is_duplicate_; };
  void mark_duplicate() { is_duplicate_ = true; };
};

class packet_list {
public:
  packet_list() {};
  virtual ~packet_list();

  void put(std::shared_ptr<packet> packet);
  virtual bool get(std::shared_ptr<packet> packet) = 0;

protected:
  std::list<std::shared_ptr<packet>> packets_;
};

class fragmented_packet_list : public packet_list {
public:
  fragmented_packet_list() {};

  bool get(std::shared_ptr<packet> packet);
};

class segmented_packet_list : public packet_list {
public:
  segmented_packet_list() {};

  bool get(std::shared_ptr<packet> packet);
};


int uint32_delta(uint32_t curr, uint32_t prev);
short uint16_delta(uint16_t curr, uint16_t prev);
