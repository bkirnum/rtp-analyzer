#include "Options.h"

Options::Options():
     using_values_from_sdp(false)
   , enable_silence_padding(true)
   , enable_tone_generation(true)
   , disable_media_generation(false)
   , disable_csv_generation(false)
   , discard_duplicate_packets(false)
   , compensate_invalid_timestamps(false)
   , discard_out_of_order_packets(false)
   , silence_padding_limit(100000)
   , enable_wav(false)
   , enable_packet_arrays(false) {
}

Options::~Options() {
  for (std::list<std::string>::iterator i = file_names_str.begin(); i != file_names_str.end(); ) {
    i = file_names_str.erase(i);
  }
  composite_filename_.erase();
}

void Options::UsingValuesFromSDP() {
  if (using_values_from_sdp) return;
  using_values_from_sdp = true;
}

void Options::GetFirstFilename(std::string& filename) {
  filename = "";
  file_names_iter = file_names_str.begin();
  if (file_names_iter == file_names_str.end()) return;
  filename = (*file_names_iter);
}

void Options::GetNextFilename(std::string& filename) {
  filename = "";
  file_names_iter++;
  if (file_names_iter == file_names_str.end()) return;
  filename = (*file_names_iter);
}
#if 0
void Options::ParseCLIArgs(int argc, char* argv[]) {
  list<unsigned>::iterator l_IterSSRCValues = m_SSRCValues.begin();
  for (int count = 1; count < argc; count++ ) {
    //cout << "  argv[" << count << "]   " << argv[count] << "\n";
    string l_strCmd((const char*)argv[count]);
    ci_string l_strCmdType (l_strCmd.substr(0, 2).c_str());
    ci_string l_strCmdArg (l_strCmd.substr(2).c_str());
    unsigned   l_uiPos = 0;
    unsigned   l_uiValue = 0;
    uint16_t l_usValue = 0;
    uint8_t  l_ucValue = 0;
    list<string>::iterator i = file_names_str.begin();

    if ("-f" == l_strCmdType)
    {
       /////////////////////////////////////////////////////////////////////////
       // Make sure all paths are absolute
       /////////////////////////////////////////////////////////////////////////
       string l_strFilePath;
       string l_strFileName;
       string l_strFileNameFull;
       if (2 < l_strCmd.length())
       {
          l_strFilePath = GetFullPath(l_strCmd.substr(2));
          l_strFileName = GetFileName(l_strCmd.substr(2));
          l_strFileNameFull = l_strFilePath + l_strFileName;
          //cout << "  cmd[" << count << "] " << l_strCmdType.c_str() << " " << l_strCmdArg.c_str() << "\n";
          file_names_str.insert(i, l_strFileNameFull);
       }
    }
    else if ("-d" == l_strCmdType)
    {
       if (l_strCmdArg == "DisableMediaGeneration")
       {
          disable_media_generation = true;
       }
       else if (l_strCmdArg == "DisableCSVGeneration")
       {
          disable_csv_generation = true;
       }
       else if (l_strCmdArg == "DisableSilencePadding")
       {
          enable_silence_padding = false;
       }
       else if (GetValue(l_strCmdArg, "SilencePaddingLimit=", l_uiValue))
       {
          silence_padding_limit = l_uiValue;
       }
       else if (l_strCmdArg == "DisableToneGeneration")
       {
          enable_tone_generation = false;
       }
       else if (l_strCmdArg == "DiscardDuplicatePackets")
       {
          discard_duplicate_packets = true;
       }
       else if (l_strCmdArg == "CompensateInvalidTimestamps")
       {
          compensate_invalid_timestamps = true;
       }
       else if (l_strCmdArg == "DiscardOutOfOrderPackets")
       {
          discard_out_of_order_packets = true;
       }
       else if (l_strCmdArg == "EnableWAV")
       {
          enable_wav = true;
       }
       else if (l_strCmdArg == "EnablePacketArrays")
       {
          enable_packet_arrays = true;
       }
    }
    //Create a composite WAV file
    else if ("-w" == l_strCmdType)
    {
       /////////////////////////////////////////////////////////////////////////
       // Make sure all paths are absolute
       /////////////////////////////////////////////////////////////////////////
       string l_strFilePath;
       string l_strFileName;
       string l_strFileNameFull;
       if (2 < l_strCmd.length())
       {
          l_strFilePath = GetFullPath(l_strCmd.substr(2));
          l_strFileName = GetFileName(l_strCmd.substr(2));
          l_strFileNameFull = l_strFilePath + l_strFileName;
          //cout << "  cmd[" << count << "] " << l_strCmdType.c_str() << " " << l_strCmdArg.c_str() << "\n";
          m_StrFileNameComposite = l_strFileNameFull;
       }
    }
    else if ("-i" == l_strCmdType)
    {
       if (GetValue(l_strCmdArg, "ssrc=", l_uiValue))
       {
          m_SSRCValues.insert(l_IterSSRCValues, l_uiValue);
          //cout << "  cmd[" << count << "] " << l_strCmdType.c_str() << " " << l_strCmdArg.c_str() << " = " << l_uiValue << "\n";
       }
    }
  }
  //if (!m_StrFileNameComposite.empty())
  //{
  //   cout << "\n" << m_StrFileNameComposite.c_str();
  //   for (l_IterSSRCValues = m_SSRCValues.begin(); l_IterSSRCValues != m_SSRCValues.end(); l_IterSSRCValues++)
  //   {
  //      cout << " " << *l_IterSSRCValues;
  //   }
  //   cout << "\n\n";
  //}
}
#endif

bool Options::IsComposite(unsigned value) {
  for (auto it = ssrc_values_.begin(); it != ssrc_values_.end(); it++)
  {
    if (*it == value) return true;
  }
  return false;
}

void Options::GetCompositeFilename(std::string& filename) {
  filename = composite_filename_;
}

unsigned  Options::GetCompositeNumChannels() {
   return static_cast<unsigned>(ssrc_values_.size());
}
