#pragma once

#include <arpa/inet.h>

/* DLT values for the WebAssembly build. Packet.cpp only needs these constants.
   They match the Linux libpcap values used by the native build. The real
   pcap.h also pulls in the byte-order functions; this stub does that too. */
#define DLT_NULL 0
#define DLT_EN10MB 1
#define DLT_RAW 12
#define DLT_LINUX_SLL 113
