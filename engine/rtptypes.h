#pragma once

//****************************** Constant Definitions ***********************

#define INPUT
#define OUTPUT
#define IO
#define FIRST_PACKET                 0
#define NOT_FIRST_PACKET             1
#define ERROR_FILE_NOT_OPEN          0
#define ERROR_FILE_ALREADY_OPEN      1
#define NA                       12345
#define IDENTICAL_ADDRESSES          0

#define FRAME                      240
#define SIZE_OF_SAMPLE             480

#define CHECK_SUM                    6
#define BUFF_MAX_SIZE           524288
#define PACKET_MAX_SIZE            300
#define PAYLOAD_BUFFER_MAX_SIZE  65535

#define SIZE_OF_IPV4_ADDRESS         4
#define SIZE_OF_IPV6_ADDRESS        16
#define MAX_SESSIONS              4000
#define INITIAL_VALUE               -1

//********** values definition *********
#define TCP                          6 
#define RTCP_UPPER_RANGE           205 
#define RTCP_LOWER_RANGE           200


//********** shifting definition (within a packet) *********


#define UDP_HEADER_PTR(p)           ((uint8_t*)((p)+IP_HEADER_SIZE(p)))

#define COMFORT_NOISE_LEVEL(p)      (*(uint8_t*)((p))&0x7f)

#define SIZE_OF_CONVERSION_ARRAY    15


//****************************** Enumeration definitions ********************

typedef enum
{
   RsltFAIL,
   RsltOK
} RetCode_t;

typedef enum
{
     UNSUPPORTED_UDP
   , RTP
   , T38
   , RTCP
   , MGCP
   , SIP
   , STUN
} UDP_Types;

#define PLT_NOT_RTP ((uint16_t)-1)
#define G711ULAW_T           0
#define G726_T               2 //G.721 / G.726-32
#define GSM                  3
#define G723_T               4
#define T38_T                6
#define RTCP_T               7
#define G711_T               8
#define G722_T               9
#define CMFTNOISE           13
#define G729_T              18
#define Raw_T               20
#define H261_T              31
#define H263_T              34
// Dynamic payload type values and some defaults
#define DYNAMIC_PLT_FIRST   95
#define PLT_GSMEFR          99
#define PLT_GSM             97
#define PLT_MSGSM          101
#define PLT_RFC2833        101
#define PLT_RFC2198        102
#define PLT_MPEG4VIDEO     103
#define PLT_G726           104
#define PLT_H263VIDEO      105
#define PLT_H264VIDEO      106
#define PLT_EVRC           107
#define PLT_VP8            100
#define PLT_VP9            108
#define PLT_GSMAMR         110
#define PLT_AMRWB           96
#define PLT_OPUS           111
#define PLT_ILBC           113
#define PLT_EVS            106
#define DYNAMIC_PLT_LAST   127
#define OUT_OF_CODER_RANGE 128 // Must be largest enumeration value

//***************************** Typedef definitions *************************

typedef enum
{
   STATUS_NO_ERROR,
   STATUS_FILE_ACCESS_ERROR,
   STATUS_ALLOCATION_ERROR,
   STATUS_ALGORITHM_ERROR1,
   STATUS_ALGORITHM_ERROR2,
   STATUS_ALGORITHM_ERROR3,
   STATUS_ALGORITHM_ERROR4,
   STATUS_DUPLICATE_PACKET,
   STATUS_INVALID_TIMESTAMP,
} AppStatus;

typedef enum
{
   G726_2BitsPerSample = 2,
   G726_3BitsPerSample,
   G726_4BitsPerSample,
   G726_5BitsPerSample
} G726BitsPerSampleValues;

#define RFC2198_REDUNDANCY_LEVEL_MIN 0
#define RFC2198_REDUNDANCY_LEVEL_MAX 7
