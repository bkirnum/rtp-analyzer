//
//  ContentView.swift
//  RTP Analyzer App
//
//  Created by Bob Kirnum on 7/30/25.
//

import SwiftUI
import UniformTypeIdentifiers
import Combine

struct streamInfo: Identifiable {
  var id = UUID()
  
  var info: String
}
class ParserInfoManager: ObservableObject {
  @Published var streamsFound = [streamInfo]()
  func addStreamInfo(info: String) {
    DispatchQueue.main.async {    self.streamsFound.append(streamInfo(info: info))
    }
  }
  
  @Published var packetsParsed = 0
  func updatePacketsParsed(packetsParsed: Int) {
    DispatchQueue.main.async {    self.packetsParsed = packetsParsed
    }
  }
  
  func reset() {
    self.streamsFound.removeAll()
    self.packetsParsed = 0
  }
}
var globalParserInfoManager = ParserInfoManager()

struct ContentView: View {
  @State var filename = "filename"
  @State var fileurl = "file://path/filename"
  @State var filepath = "/path/filename"
  @State var showFileChooser = false
  @ObservedObject var parserInfoManager = globalParserInfoManager
  let myFont = Font
    .system(size: 14)
    .monospaced()
  
  @State private var disableMediaGeneration = false
  @State private var disableCsvGeneration = false
  @State private var enablePacketArrays = false
  
  @ObservedObject var queryForCodecManager = globalQueryForCodecManager
  
  var body: some View {
    HStack {
      VStack {
        Button("Open") {
          globalParserInfoManager.reset()
          let panel = NSOpenPanel()
          //panel.allowedContentTypes = [.pcap]
          panel.allowsMultipleSelection = false
          panel.canChooseDirectories = false
          if panel.runModal() == .OK {
            self.filename = panel.url?.lastPathComponent ?? "<none>"
            self.fileurl = panel.url?.absoluteString ?? "<none>"
            self.filepath = self.fileurl.replacingOccurrences(of: "file://", with: "")
          }
        }
        .padding(0.0)
        .frame(width: /*@START_MENU_TOKEN@*/75.0/*@END_MENU_TOKEN@*/, height: /*@START_MENU_TOKEN@*/30.0/*@END_MENU_TOKEN@*/)
        
        
        Button("Parse") {
          globalParserInfoManager.reset()
          self.doParse()
        }
        .frame(width: 75.0, height: 30.0)
      }
      VStack {
        HStack {
          Text("File Name : ")
            .multilineTextAlignment(.leading)
            .padding(10.0)
            .frame(width: 200.0)
          Text(filename)
            .multilineTextAlignment(.leading)
            .padding(10.0)
            .frame(width: 500.0)
            .border(.black)
        }
        HStack {
          Text("Packets Parsed : ")
            .multilineTextAlignment(.leading)
            .padding(10.0)
            .frame(width: 200.0)
          
          Text("\(parserInfoManager.packetsParsed)")
            .padding(10.0)
            .frame(width: 500.0)
            .border(.black)
        }
        ScrollView {
          VStack(alignment: .leading) {
            ForEach (parserInfoManager.streamsFound) { info in
              Text(info.info)
                .lineLimit(nil)
                .font(myFont)
            }
          }.frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(10.0)
        .border(.black)
        GroupBox(label: Text("Options").bold()) {
          Toggle("Disable Media Generation", isOn: $disableMediaGeneration)
            .onChange(of: disableMediaGeneration) { value in
              // action...
              if (disableMediaGeneration) {
                pcap_parser_wrapper().disableMediaGeneration()
              } else{
                pcap_parser_wrapper().enableMediaGeneration()
              }
              print("Disable Media Generation : ", value)
            }.frame(maxWidth: .infinity, alignment: .leading)
          Toggle("Disable CSV Generation", isOn: $disableCsvGeneration)
            .onChange(of: disableCsvGeneration) { value in
              if (self.disableCsvGeneration) {
                pcap_parser_wrapper().disableCsvGeneration()
              } else {
                pcap_parser_wrapper().enableCsvGeneration()
              }
              print("Disable CSV Generation : ", value)
            }.frame(maxWidth: .infinity, alignment: .leading)
          Toggle("Enable Packet Arrays", isOn: $enablePacketArrays)
            .onChange(of: enablePacketArrays) { value in
              // action...
              if (self.enablePacketArrays) {
                pcap_parser_wrapper().enablePacketArrays()
              } else {
                pcap_parser_wrapper().disablePacketArrays()
              }
              print("Enable Packet Arrays : ", value)
            }.frame(maxWidth: .infinity, alignment: .leading)
        }
        .border(.black)
      }
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
    .padding(.all, 10.0)
    .sheet(isPresented: $queryForCodecManager.showQueryForCodec) {
      QueryCodecView(isVisible: self.$queryForCodecManager.showQueryForCodec)
    }
  }

  func doParse() {
    #if !os(xrOS)
    DispatchQueue.global(qos: .userInitiated).async {
      pcap_parser_wrapper().parse(self.filepath)
    }
    #endif
  }
  
}

struct ContentView_Previews: PreviewProvider {
    static var previews: some View {
        ContentView()
    }
}

@_cdecl("CallbackUpdatePacketsParsed") dynamic
func swiftCallbackUpdatePacketsParsed(packetsParsed: Int) {
  globalParserInfoManager.updatePacketsParsed(packetsParsed: packetsParsed)
}

@_cdecl("CallbackFoundNewStream") dynamic
func swiftCallbackFoundNewStream(stream: UnsafePointer<CChar>) {
  globalParserInfoManager.addStreamInfo(info: String(cString: stream))
}

@_cdecl("CallbackQueryForCodec") dynamic
func swiftCallbackQueryForCodec(packetInfo: UnsafePointer<CChar>, payloadType: UnsafePointer<CChar>) {
  if (globalQueryForCodecManager.codecs.isEmpty) {
    for index in 0..<pcap_parser_wrapper().codecs_size() {
      globalQueryForCodecManager.codecs.append(pcap_parser_wrapper().codec_(at_index: index))
    }
  }
  globalQueryForCodecManager.queryForCodec(packetInfo: String(cString: packetInfo), payloadType: String(cString: payloadType))
}

class QueryForCodecManager: ObservableObject {
  @Published var showQueryForCodec = false
  @Published var packetInfo = ""
  @Published var payloadType = ""
  @Published var disableSourceAddress = false
  @Published var disableSourcePort = false
  @Published var disableDestAddress = false
  @Published var disableDestPort = false
  @Published var useSameCodecForSamePlt = false
  var codecs: [String] = []
  func queryForCodec(packetInfo: String, payloadType: String) {
    DispatchQueue.main.async {
      self.packetInfo = packetInfo
      self.payloadType = payloadType
      self.showQueryForCodec = true
    }
  }
}
var globalQueryForCodecManager = QueryForCodecManager()

struct QueryCodecView: View {
  @Binding var isVisible: Bool
  @State var active = false

  @ObservedObject var queryForCodecManager = globalQueryForCodecManager
  
  @State private var selectedCodec = globalQueryForCodecManager.codecs[0]
  
  let codecInfo = CodecInfo()

  var body: some View {
    VStack {
      VStack {
        HStack {
          Text("Stream : ")
            .multilineTextAlignment(.leading)
            .padding(10.0)
            .frame(width: 80)
          Text(queryForCodecManager.packetInfo)
            .multilineTextAlignment(.leading)
            .padding(10.0)
            .frame(width: 550.0)
            .border(.black)
        }
        HStack {
          Text("PLT : ")
            .multilineTextAlignment(.leading)
            .padding(10.0)
            .frame(width: 80)
          Text(queryForCodecManager.payloadType)
            .multilineTextAlignment(.leading)
            .padding(10.0)
            .frame(width: 100.0)
            .border(.black)
          Spacer()
        }
      }
      HStack {
        Picker("Identify Codec : ", selection: $selectedCodec) {
          ForEach (globalQueryForCodecManager.codecs, id: \.self) { codec in
            Text(codec)
          }
        }
        Toggle("Use same codec for same PLT", isOn: $queryForCodecManager.useSameCodecForSamePlt)
          .onChange(of: queryForCodecManager.useSameCodecForSamePlt) { value in
            // action...
            print("Use same codec for same PLT : ", value)
          }.frame(maxWidth: .infinity, alignment: .leading)
      }
      HStack {
        GroupBox(label: Text("Ignore Packets with Same . . . ").bold()) {
          HStack {
            Toggle("Source IP", isOn: $queryForCodecManager.disableSourceAddress)
              .onChange(of: queryForCodecManager.disableSourceAddress) { value in
                // action...
                print("Ignore Packets with Same Source IP : ", value)
              }
            Toggle("Source Port", isOn: $queryForCodecManager.disableSourcePort)
              .onChange(of: queryForCodecManager.disableSourcePort) { value in
                print("Ignore Packets with Same Source Port : ", value)
              }
            Toggle("Dest IP", isOn: $queryForCodecManager.disableDestAddress)
              .onChange(of: queryForCodecManager.disableDestAddress) { value in
                // action...
                print("Ignore Packets with Same Dest IP : ", value)
              }
            Toggle("Dest Port", isOn: $queryForCodecManager.disableDestPort)
              .onChange(of: queryForCodecManager.disableDestPort) { value in
                // action...
                print("Ignore Packets with Same Dest Port : ", value)
              }
          }
        }
        .frame(alignment: .leading)
        .border(.black)
        Spacer()
        Button("  Ok        ") {
          codecInfo.payloadType = queryForCodecManager.payloadType
          codecInfo.codec = selectedCodec
          codecInfo.disableSourceAddress = queryForCodecManager.disableSourceAddress
          codecInfo.disableSourcePort = queryForCodecManager.disableSourcePort
          codecInfo.disableDestPort = queryForCodecManager.disableDestAddress
          codecInfo.useSameCodecForSamePlt = queryForCodecManager.useSameCodecForSamePlt
          pcap_parser_wrapper().codec_info_callback(codecInfo)
          self.isVisible = false
        }
        //.padding(0.0)
        //.frame(width: /*@START_MENU_TOKEN@*/75.0/*@END_MENU_TOKEN@*/, height: /*@START_MENU_TOKEN@*/30.0/*@END_MENU_TOKEN@*/)
        
        Button("Cancel") {
          pcap_parser_wrapper().codec_info_callback(codecInfo)
          self.isVisible = false
        }
        //.frame(width: 75.0, height: 30.0)
      }
      GroupBox(label: Text("Options").bold()) {
        Spacer()
      }
      .frame(maxWidth: .infinity, alignment: .leading)
      .border(.black)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
    .padding(.all, 10.0)
  }
}

struct QueryCodecView_Previews: PreviewProvider {
    static var previews: some View {
      QueryCodecView(isVisible: .constant(true))
    }
}
