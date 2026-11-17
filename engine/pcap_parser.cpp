//
//  pcap_parser.cpp
//  RTP Analyzer
//
//  Created by Bob Kirnum on 12/26/22.
//

#ifdef __cplusplus
extern "C" {
#endif
#include "parser_callbacks.h"
#ifdef __cplusplus
}
#endif

#include "pcap_parser.hpp"

bool ignore_packet(std::shared_ptr<packet> packet) {
   if ((global_map_ip_address_filter_src_.count(packet->internet_protocol()->ip_address_src())) && (global_map_ip_address_filter_src_[packet->internet_protocol()->ip_address_src()] == "ignore")) return true;
   if ((global_map_ip_address_filter_dst_.count(packet->internet_protocol()->ip_address_dst())) && (global_map_ip_address_filter_dst_[packet->internet_protocol()->ip_address_dst()] == "ignore")) return true;
   if ((global_map_udp_port_filter_src_.count(packet->transport_layer()->port_src())) && (global_map_udp_port_filter_src_[packet->transport_layer()->port_src()] == "ignore")) return true;
   if ((global_map_udp_port_filter_dst_.count(packet->transport_layer()->port_dst())) && (global_map_udp_port_filter_dst_[packet->transport_layer()->port_dst()] == "ignore")) return true;
   return false;
}

void pcap_parser::parse(const std::string& filename) {
  pcap_t* pcap = nullptr;
  pcap_pkthdr* pcap_pkthdr = nullptr;
  unsigned packet_length;
  char pcap_error[PCAP_ERRBUF_SIZE];
  bool stop_request = false;
  bool got_first_pcap_header = false;
  u_char*  pcap_packet = nullptr;
  std::ostringstream file_name_src;
  double network_time_start = 0.0;
  double network_time = 0.0;
  //const filesystem::path capture_path = filename.substr(0, filename.find_last_of("."));
  const std::filesystem::path output_path = std::string("Documents") + filename.substr(filename.find_last_of("/"), filename.find_last_of(".") - filename.find_last_of("/"));
  //const filesystem::path output_path = filename.substr(0, filename.find_last_of("."));

  if (NULL == (pcap = pcap_open_offline(filename.c_str(), pcap_error))) {
     return;
  }
  std::filesystem::create_directory(output_path);
  std::filesystem::path path(output_path.string() + "/");
  session_manager_.set_path(path);
  global_map_payload_type_codec_.insert(global_map_media_type_payload_type_codec_base_.at("audio").begin(), global_map_media_type_payload_type_codec_base_.at("audio").end());
  global_map_payload_type_codec_.insert(global_map_media_type_payload_type_codec_base_.at("video").begin(), global_map_media_type_payload_type_codec_base_.at("video").end());

  int link_layer_type = pcap_datalink(pcap);
  switch (link_layer_type) {
    case DLT_LINUX_SLL:
      break;
    case DLT_EN10MB:
      break;
    case DLT_RAW:
      break;
    case DLT_NULL:
      break;
    default:
      return;
  }
  codecs_initialize();
  fragmented_packet_list fragmented_packet_list;
  segmented_packet_list segmented_packet_list;
  while (1) {
    // Periodically check to see if the Stop button was pushed.
    if (!(packets_parsed_ % 100)) {
      invokeSwiftCallbackUpdatePacketsParsed(static_cast<int>(packets_parsed_));
      //if (::WaitForSingleObject(m_hStopEvent, 50) != WAIT_TIMEOUT)
      //{
      //  stop_request = true;
      //  break;
      //}
    }
    if (pcap_next_ex(pcap, &pcap_pkthdr, (const u_char **) &pcap_packet) <= 0) break;
    if (NULL == pcap_pkthdr) continue;
    if (NULL == pcap_packet) continue;
    if (false == got_first_pcap_header) {
       got_first_pcap_header = true;
       network_time_start = get_time(pcap_pkthdr);
    }
    network_time = get_time(pcap_pkthdr) - network_time_start;
    std::string capture_time = get_date_time(pcap_pkthdr);
    ++packets_parsed_;
    // Debug allows break on specific packet . . .
    if ((packets_parsed_ >= 57) && (packets_parsed_ <= 57)) {
       packets_parsed_ = packets_parsed_;
    }
    // Handle odd (invalid) case where caplen is greater than len.
    packet_length = (pcap_pkthdr->caplen <= pcap_pkthdr->len) ? pcap_pkthdr->caplen : pcap_pkthdr->len;
    std::shared_ptr<packet>packet (new class packet(pcap_packet, packet_length, packets_parsed_, link_layer_type));

    if (packet->internet_protocol()) {
       //UDP can be SIP, RTP, or RTCP
       if (packet->internet_protocol()->protocol() == "UDP") {
          if (NULL == packet->transport_layer()) continue;

          /////////////////////////////////////////////////////////////
          //IP fragmentation
          /////////////////////////////////////////////////////////////
          if (packet->internet_protocol()->more_fragments()) {
             //Give this packet to the fragment list.
             fragmented_packet_list.put(packet);
             continue;
          } else {
             // No more fragments and offset is not 0 so this is the last fragment.
             if (packet->internet_protocol()->fragment_offset() > 0) {
                //Find any previously saved fragments and combine their payload(s) to the current packet->
                // No more segments so this is the last segment.
                //Find any previously saved segments and combine their payload(s) to the current packet->
                //Create a new copy of the last packet so the packet pointer is unique from what was given to the segment list
                fragmented_packet_list.get(packet);
                packet->transport_layer_process();
                packet->application_layer_process();
             }
          }
          /////////////////////////////////////////////////////////////
       }

       //////////////////////////////////////////////////////////////////
       //Handle segmented TCP in order to support SIP / SDP.
       //////////////////////////////////////////////////////////////////
       if (packet->internet_protocol()->protocol() == "TCP") {
          if (NULL == packet->transmission_control_protocol()) continue;

          //Only handle TCP segments to / from SIP ports.
          if (global_options_.ignore_sip_sdp_ || ((packet->transmission_control_protocol()->port_src() != "5060") && (packet->transmission_control_protocol()->port_dst() != "5060"))) continue;

          //Save this TCP segment to the list.
          if (!packet->transmission_control_protocol()->push()) {
             segmented_packet_list.put(packet);
             continue;
          }
          ///////////////////////////////////////////////////////////////////////////////
          //Can't use packet pointer after it is given to segmented packet list.
          ///////////////////////////////////////////////////////////////////////////////

          // No more segments so this is the last segment.
          //Find any previously saved segments and combine their payload(s) to the current packet->
          //Create a new copy of the last packet so the packet pointer is unique from what was given to the segment list
          segmented_packet_list.get(packet);
          packet->application_layer_process();
          /////////////////////////////////////////////////////////////
       }

       /////////////////////////////////////////////////////////////
       //Process unfragmented packets
       /////////////////////////////////////////////////////////////
       class session* session = NULL;

       if (packet->virtual_extensible_lan()) {
          if (!packet->virtual_extensible_lan()->vx_lan_network_id()) continue;
       }

       //Sessions only handle SIP, RTP, or RTCP packets
       if (packet->session_initiation_protocol()) {
          if (!packet->session_initiation_protocol()->has_sdp()) continue;
          session = session_manager_.find_session(packet);
          if (session) {
             //If there's an existing session insert this packet into the session.
             session->insert(packet, network_time, capture_time);
          } else {
             //Must first determine codec if not yet known.
             //If there's not an existing session create a new one from this packet->
             session = session_manager_.new_session(packet);
             if (session) {
                session->insert(packet, network_time, capture_time);
             }
          }
       } else if (packet->realtime_transport_protocol()) {
          if (packet->realtime_transport_protocol()->version() != 2) continue;
         std::string codec;
         std::string payload_type = packet->realtime_transport_protocol()->payload_type();
         std::map <std::string, std::string> options;

          if (ignore_packet(packet)) continue;
          session = session_manager_.find_session(packet);
          if (session) {
                //If we do not yet know the codec type prompt the user to provide details.
//                        codec = session->map_port_payload_type_codec()[payload_type];
//                        if (codec.empty())
            std::string media_type = session->get_media_type(packet->user_datagram_protocol()->port_dst());
             if (session->map_port_payload_type_codec()[packet->user_datagram_protocol()->port_dst()].count(payload_type)) {
                codec = session->map_port_payload_type_codec()[packet->user_datagram_protocol()->port_dst()][payload_type];
             } else if (global_map_payload_type_codec_.count(payload_type)) {
                codec = global_map_payload_type_codec_.at(payload_type);
             } else {
                // Get value from user and pass to session item.
               std::string packet_info;
               packet_info = "Packet No. " + std::to_string(packets_parsed_) + " : ";
               packet_info += packet->internet_protocol()->ip_address_src() + ":" + packet->transport_layer()->port_src();
               packet_info += " -> " + packet->internet_protocol()->ip_address_dst() + ":" + packet->transport_layer()->port_dst();
               packet_info += " ssrc (" + packet->realtime_transport_protocol()->ssrc() + ")";
               invokeSwiftCallbackQueryForCodec(packet_info.c_str(), payload_type.c_str());
               std::unique_lock<std::mutex> lock(mutex_codec_info_callback_);
               condition_variable_codec_info_callback_.wait(lock);
               parse_codec_info(packet->internet_protocol()->ip_address_src()
                              , packet->transport_layer()->port_src()
                              , packet->internet_protocol()->ip_address_dst()
                              , packet->transport_layer()->port_dst()
                              , payload_type
                              , codec
                              , options);
               // New codec for session (destination port not in SDP?), update session.
               session->set_port_media_type(packet->user_datagram_protocol()->port_dst(), global_map_codec_media_type::at(codec));
             }
             if (!ignore_packet(packet)) {
                bool new_stream_added;
                //If there's an existing session insert this packet into the session.
                session->insert(packet, network_time, capture_time, codec, options, new_stream_added);
                if (new_stream_added) {
                  std::string stream_info = std::to_string(session->id()) + " : " + std::to_string(packet->packet_no()) + " : " + session->GetInfo() + " " + codec;
                   if (!stream_info.empty()) {
                     invokeSwiftCallbackFoundNewStream(stream_info.c_str());
                   }
                }
             }
          } else { // !session
             if (global_map_port_payload_type_codec_.count(packet->transport_layer()->port_dst()) && global_map_port_payload_type_codec_[packet->transport_layer()->port_dst()].count(payload_type)) {
                codec = global_map_port_payload_type_codec_[packet->transport_layer()->port_dst()][payload_type];
             } else if (global_map_payload_type_codec_.count(payload_type)) {
                codec = global_map_payload_type_codec_.at(payload_type);
             } else {
                // Get value from user and pass to session item.
               std::string packet_info;

               packet_info = "Packet No. " + std::to_string(packets_parsed_) + " : ";
               packet_info += packet->internet_protocol()->ip_address_src() + ":" + packet->transport_layer()->port_src();
               packet_info += " -> " + packet->internet_protocol()->ip_address_dst() + ":" + packet->transport_layer()->port_dst();
               packet_info += " ssrc (" + packet->realtime_transport_protocol()->ssrc() + ")";
               invokeSwiftCallbackQueryForCodec(packet_info.c_str(), payload_type.c_str());
               std::unique_lock<std::mutex> lock(mutex_codec_info_callback_);
               condition_variable_codec_info_callback_.wait(lock);
               parse_codec_info(packet->internet_protocol()->ip_address_src()
                              , packet->transport_layer()->port_src()
                              , packet->internet_protocol()->ip_address_dst()
                              , packet->transport_layer()->port_dst()
                              , payload_type
                              , codec
                              , options);
             }
             if (!ignore_packet(packet)) {
                //If there's not an existing session create a new one from this packet->
                session = session_manager_.new_session(packet, codec, options);
                if (session) {
                   bool new_stream_added;
                   session->insert(packet, network_time, capture_time, codec, options, new_stream_added);
                  std::string stream_info = std::to_string(session->id()) + " : " + std::to_string(packet->packet_no()) + " : " + session->GetInfo() + " " + codec;
                   if (!stream_info.empty()) {
                     invokeSwiftCallbackFoundNewStream(stream_info.c_str());
                   }
                }
             }
          }
       } else if (packet->realtime_transport_control_protocol()) {
          // Retrieve the RTCP feedback string and add to proper stream in session
          session = session_manager_.find_session(packet);
          if (session) {
             session->insert_feedback(packet);
          }
       }
       /////////////////////////////////////////////////////////////
    }
  }
  invokeSwiftCallbackUpdatePacketsParsed(static_cast<int>(packets_parsed_));
  pcap_close(pcap);
}

double pcap_parser::get_time(const pcap_pkthdr* pcap_pkthdr) {
  return ((double)pcap_pkthdr->ts.tv_sec + ((double)pcap_pkthdr->ts.tv_usec / 1000000.0));
}

std::string pcap_parser::get_date_time(const pcap_pkthdr* pcap_pkthdr) {
  char month[10];
  int  day, year;
  struct tm *tm;
  char timestr[16];
  std::ostringstream network_time;

  // convert the timestamp to readable format
  time_t time = (time_t)pcap_pkthdr->ts.tv_sec;
  tm = localtime(&time);
  strftime(timestr, sizeof timestr, "%H:%M:%S", tm);
  sscanf(asctime(localtime(&time)), "%*s %s %d %*s %d", month, &day, &year);

  network_time
      << std::setfill('0')
      <<  year << "-"
      << month << "-"
      << std::setw(2) << day << " "
      << timestr << "."
      << std::setw(6) << pcap_pkthdr->ts.tv_usec;
   return network_time.str();
}
