# CSV files, JSON fields, and charts

`rtp_process` and the browser **Process** button write one CSV per RTP stream. The charts on the browser page read that CSV. This page lists every column, the detect and process JSON fields, and how to read each chart.

Numbers in the examples are invented so the arithmetic is easy to check. They are not from a capture.

## Which file you get

A stream is one direction: source IP, source port, destination IP, destination port, and SSRC. Simulcast layers that share a video port stay separate streams, each with its own jitter, loss, and frames. The file name starts with the session number (four digits), then the 5-tuple and the payload type of the first packet. When a second SSRC uses that same port and payload type, the later file also includes the SSRC so the layers do not overwrite each other. A stream whose SSRC changes stays one file when the old SSRC does not send again, including when a packet is lost at the switch or the new SSRC starts a new sequence:

```text
0000_s_10.1.0.1_40000_d_10.1.0.2_40002_pt111.opus-48000-1.csv
```

`rtp_process` and the macOS app name an audio file `.{codec}-{playback rate}-{channels}.csv`. The codec text is the part before the first slash. An Opus file from `rtp_process` and from the browser always uses channel count 1, because the decoded PCM is one channel even when the rtpmap is `opus/48000/2`. The browser uses the same pattern for other audio and for video. Those filename numbers are the playback rate and the channel count written into the WAV. They are separate from the per-packet **Opus Channels** column, and separate from the RTP timestamp clock.

A video file from `rtp_process` or the macOS app drops the rate and the channel count: `0001_s_10.1.0.3_50000_d_10.1.0.4_50002_pt102.H264.csv`. The browser video name keeps them (`H264-90000-1`).

Three headers are in use. The shared columns are identical, including the two spaces after the comma that follows `Network Time Delta (s)`. The charts look columns up by this exact header text.

Audio, `rtp_process` and the browser:

```text
No., PCAP No., Capture Time, Timestamp, Sequence Number, SSRC, Payload Type, Marker, Network Time (s), RTP Time (s), Network Time Normalized (s), RTP Time Normalized (s), Network Time Delta (s),  Network Time Delta Normalized Sum (s), RTP Time Delta (s), Network Delay (s), Network Jitter (s), Network Drift (s), Payload Size, Timestamp Delta, Sequence Gap, Padding Flag, Average Bitrate (kbps), RFC2833 Event, RFC2833 End of Event, RFC2833 Duration, RFC2833 Event Volume, Comfort Noise Level, Abs Mean
```

A cleartext Opus stream inserts five columns after `Average Bitrate (kbps)` and before `RFC2833 Event`. An SRTP stream does not. See [Opus TOC columns](#opus-toc-columns).

Video from `rtp_process` and the macOS app uses the shared columns through `Average Bitrate (kbps)`, then the [video columns](#video-columns). The browser video CSV stops at `Average Bitrate (kbps)`. The charts use the shared columns, so both files chart the same way.

Rows are in capture order, one per RTP packet accepted into the stream. A duplicate is kept, with sequence gap 0, unless duplicate discarding is turned on. Time columns are seconds with six digits after the decimal.

## How a row is computed

**Capture Time** in `rtp_process` and the browser is the pcap timestamp as seconds since the Unix epoch (`1700000000.000000`). The macOS app writes local time instead, `year-Mon-day HH:MM:SS.microseconds`.

**Network Time (s)** is seconds since the first packet of the capture file, including SIP and STUN. A stream that starts later in the file has a non-zero network time on row 1.

**Network Time Normalized (s)** is seconds since the first packet of this stream. It is the running sum of the capture gaps. Row 1 is 0.

**RTP Time (s)** is the raw RTP timestamp times the seconds per tick. A stream whose first timestamp is 800000 at an 8 kHz clock has RTP time 100.000000 on row 1.

**RTP Time Normalized (s)** starts at 0 and adds each timestamp delta times the seconds per tick, in arrival order. An out-of-order packet with an earlier timestamp moves it backward.

The seconds per tick is the RTP timestamp clock:

| Codec | Seconds per tick |
| --- | --- |
| Opus, RED, Speex | `1 /` rtpmap clock. Opus is 48000 Hz even when the playback rate or the channel count is different. |
| AMR-WB | 1/16000 |
| Video | 1/90000 |
| Other audio, including G.711 and G.722 | 1/8000 |

G.722 audio samples are 16 kHz. The RTP timestamp clock in RFC 3551 is 8 kHz, and the CSV uses the timestamp clock.

Deltas stay at their previous values (0 at the start of the stream) on the first packet, and on any packet whose previous timestamp was 0. A timestamp of 0 is treated as "no previous packet", so a stream that starts at timestamp 0 also leaves the second row's deltas at 0. A packet that changes the SSRC does the same: that row repeats the previous deltas, and the next packet measures against the new SSRC's first packet.

Timestamp and sequence deltas handle wrap. A timestamp step is treated as a wrap when one value is below `0x3fffffff` and the other is above `0xbfffffff`. A sequence step wraps when one value is below `0x3fff` and the other is above `0xbfff`. Any other step is a plain signed subtraction.

**Network Time Delta Normalized Sum (s)** is a running sum of `capture gap − expected gap`. The expected gap is the previous packet's sample count, times the sequence gap, times the seconds per tick. For G.711 the sample count is the payload size in bytes. For clear Opus the browser takes the count from the TOC: frame count times the frame duration at 48 kHz (a 20 ms frame is 960). `rtp_process` uses the decoded sample count, which matches the TOC on a normal packet and can differ by a fraction of a millisecond when the decoder disagrees. When that count is still 0, the expected gap is 0 and the sum just accumulates capture gaps. On a `rtp_process` video row the sample count is the extracted payload size in bytes. The browser video path leaves the count at 0, so on a browser video CSV this column equals **Network Time Normalized (s)**. Read it on audio.

## Shared columns

| Column | Unit | How it is computed |
| --- | --- | --- |
| No. | count | RTP packets accepted into this stream, starting at 1. |
| PCAP No. | count | Packet index in the file, starting at 1. Counts every datagram the reader walked. |
| Capture Time | see above | Pcap timestamp. Epoch seconds in `rtp_process` and the browser. Local `year-Mon-day HH:MM:SS.microseconds` in the macOS app. |
| Timestamp | ticks | RTP timestamp, decimal. |
| Sequence Number |  | RTP sequence number, decimal. |
| SSRC |  | Eight lowercase hex digits with an `0x` prefix, for example `0x01020304`. |
| Payload Type |  | RTP payload type, decimal. |
| Marker | 0 or 1 | RTP marker bit. |
| Network Time (s) | seconds | Seconds since the first packet of the capture file. |
| RTP Time (s) | seconds | Timestamp × seconds per tick. |
| Network Time Normalized (s) | seconds | Seconds since this stream's first packet. |
| RTP Time Normalized (s) | seconds | Sum of timestamp deltas × seconds per tick, in arrival order, starting at 0. |
| Network Time Delta (s) | seconds | Capture time of this packet minus capture time of the previous accepted packet. The inter-arrival. |
| Network Time Delta Normalized Sum (s) | seconds | Running sum of capture gap minus the gap implied by the previous packet's sample count and the sequence gap. The header has two spaces before this name. |
| RTP Time Delta (s) | seconds | Timestamp delta × seconds per tick. |
| Network Delay (s) | seconds | Always `0.000000`. The column is reserved. |
| Network Jitter (s) | seconds | This packet's capture gap minus this packet's RTP time delta. Instantaneous. The RFC 3550 estimate is a different number; it is in the process JSON and on the jitter chart, and it has no CSV column. |
| Network Drift (s) | seconds | Normalized capture time minus normalized RTP time. This is the lower plot of the RTP vs capture chart, which draws it in milliseconds. |
| Payload Size | bytes | RTP payload length. Short values are padded to three characters, so `80` is written with a leading space. |
| Timestamp Delta | ticks | Wrapped difference of RTP timestamps from the previous packet. 0 inside one video frame, because those packets share a timestamp. |
| Sequence Gap | packets | Wrapped difference of sequence numbers from the previous packet. 1 is the next packet. 0 is a duplicate of the previous sequence number. Greater than 1 means that many sequence numbers were skipped (`gap − 1` lost). Negative means the sequence went backwards. |
| Padding Flag | 0 or 1 | RTP padding bit. |
| Average Bitrate (kbps) | kbps | Cumulative RTP payload bytes, divided by normalized capture seconds, times 8/1024. RTP, UDP, and IP headers are left out. The value stays 0 until normalized time is past 1 ms. The first packet's bytes sit in the numerator before a full interval has elapsed, so the first few rows read high and then settle toward the media rate. |

## Opus TOC columns

These five columns are written only for an Opus payload that is in the clear. They sit after `Average Bitrate (kbps)` and before `RFC2833 Event`. The header names are:

- **Opus Coding Mode** — `SILK`, `hybrid`, or `CELT`.
- **Opus Bandwidth** — `NB`, `MB`, `WB`, `SWB`, or `FB`.
- **Opus Sample Rate (Hz)** — `8000`, `12000`, `16000`, `24000`, or `48000`. This is the audio bandwidth from the TOC configuration (RFC 6716 section 3.1, Table 2). The RTP timestamp clock stays 48 kHz, and the time columns above keep using 48 kHz.
- **Opus Frame Duration (ms)** — `2.5`, `5`, `10`, `20`, `40`, or `60`. Duration of one frame. A packet that carries two or more frames still reports that frame size. The TOC frame-count code is not a column.
- **Opus Channels** — `1` or `2`, from the TOC stereo bit. It can change from packet to packet.

An invented TOC byte `0x78` is config 15, stereo bit 0, one frame: `hybrid`, `FB`, `48000`, `20`, `1`.

A payload is in the clear when SDP did not mark the media port as SRTP. An `m=` line with `RTP/SAVP` or `RTP/SAVPF`, including `UDP/TLS/RTP/SAVPF`, is encrypted. `RTP/AVP` and `RTP/AVPF` are clear, and so is a stream with no SDP. The tool does not decrypt SRTP. An encrypted Opus stream keeps the ordinary audio header, and these five columns are omitted. Other codecs are unchanged. `rtp_process` and the browser use the same rule.

On a clear Opus CSV, a packet whose codec is not Opus (comfort noise, telephone-event) leaves the five cells empty so the row stays aligned. An empty payload does the same.

## Telephone-event columns

The audio header always ends with these six names. `rtp_process` and the browser append the six values only on a telephone-event packet (RFC 4733, the layout still called RFC 2833 in the header). Ordinary audio rows stop after the bitrate, or after the Opus cells. The six names stay in the header so the Opus columns stay in the same place.

| Column | What is written on a telephone-event row |
| --- | --- |
| RFC2833 Event | Quoted `"(N) <name>"` for a known event (DTMF 0–9, `*`, `#`, A–D, fax tones, line tones), or `"Unknown Event N"`. |
| RFC2833 End of Event | 1 when the end bit is set, otherwise 0. |
| RFC2833 Duration | The 16-bit duration, in RTP timestamp units. |
| RFC2833 Event Volume | The 6-bit volume field, 0–63. |
| Comfort Noise Level | Written as 0. A CN packet (RFC 3389) has a level, the low 7 bits of the first payload byte, negated. The six trailing columns are appended only on telephone-event packets, and a CN packet is a different codec, so that level is dropped. |
| Abs Mean | Written as 0. |

While a DTMF event is open, decoded audio is the dual-tone pair for that digit (events 0–15) at the packet volume, not a repeat of the previous speech frame. Duration grows with the event packets. End packets that repeat the final duration add no samples.

## Video columns

`rtp_process` and the macOS app append these after `Average Bitrate (kbps)`. The browser video CSV does not have them. Width, height, packet info, and the frame counters stay at 0 or blank when the payload is encrypted or media generation is off, because the codec object is what fills them. The columns are still in the header.

| Column | Unit | How it is computed |
| --- | --- | --- |
| RTCP Feedback | text | Feedback latched onto this RTP row (PLI, FIR, NACK, TMMBR, and similar), quoted, then cleared. |
| Packet Info | text | H.264 writes the NAL unit type, unquoted, such as `IDR(5)`, `non-IDR(1)`, or `SPS(7)`. An aggregated or fragmented unit lists the inner types in square brackets. Other video codecs leave this blank. |
| Video Frame ID | count | Increments when the RTP timestamp differs from the previous packet. Packets of one frame share an id. Starts at 0, and the first packet whose timestamp is not 0 becomes frame 1. |
| Network Frame Rate (fps) | frames/s | On a timestamp change, `1 /` the capture gap when that gap is above 10 ms. Otherwise the previous rate is kept. Inside a frame the value repeats. |
| RTP Frame Rate (fps) | frames/s | Same rule, using the RTP time delta. |
| Key Frame Time Delta (sec) | seconds | Normalized capture time since the previous key frame. Updated when a new frame's payload is part of a key frame. The first one equals the normalized time of that packet. |
| PLI | count | Times the feedback text contained `PLI`. |
| FIR | count | Times the feedback text contained `FIR`. |
| IDR | count | Increments at the start of a frame when every packet of the previous frame was part of a key or IDR picture. |
| NACK | count | Increases by one for each generic NACK, plus one for each set bit in the bitmask carried in that feedback. |
| Key | count | Key frames seen. |
| Width | pixels | From the codec object. 0 until a key frame carries the size. |
| Height | pixels | From the codec object. |
| Network Frame Rate Average (fps) | frames/s | Mean of the per-row network frame rate so far. Rows inside a frame repeat the rate, so they weigh the average. |
| RTP Frame Rate Average (fps) | frames/s | Mean of the per-row RTP frame rate so far. |

## A synthetic timing example

Invented PCMU/8000, 20 ms packets, 160-byte payloads, and the stream starts at the first packet of the file. The timestamp clock is 8 kHz, so one packet is 160 ticks and 0.020 s. The timestamps start at 8000. A previous timestamp of 0 means "no previous packet", so an example that started at timestamp 0 would leave row 2's deltas at 0 as well. Row 1 has no previous packet, so every delta stays 0 and the bitrate stays 0. **RTP Time (s)** is the raw timestamp divided by 8000, so it starts at 1.000000 while the normalized RTP time starts at 0.

| | Row 1 | Row 2, in order | Row 3, two packets skipped |
| --- | ---: | ---: | ---: |
| Capture offset | 0 | 0.020 s | 0.070 s |
| Timestamp | 8000 | 8160 | 8480 |
| Sequence | 1000 | 1001 | 1004 |
| RTP Time (s) | 1.000000 | 1.020000 | 1.060000 |
| Network Time Delta (s) | 0 | 0.020000 | 0.050000 |
| RTP Time Delta (s) | 0 | 0.020000 | 0.040000 |
| Network Time Normalized (s) | 0 | 0.020000 | 0.070000 |
| RTP Time Normalized (s) | 0 | 0.020000 | 0.060000 |
| Sequence Gap | 0 | 1 | 3 |
| Network Jitter (s) | 0 | 0 | 0.010000 |
| Network Drift (s) | 0 | 0 | 0.010000 |
| Normalized sum | 0 | 0 | −0.010000 |

Row 2 expects 160 × 1 / 8000 = 0.020 s and the capture gap matches, so the normalized sum stays 0. Row 3's sequence gap is 3, so two packets are lost. The expected gap is 160 × 3 / 8000 = 0.060 s and the capture gap is 0.050 s, so the sum moves by −0.010 s. Jitter is 0.050 − 0.040. Drift is 0.070 − 0.060. After two payloads the bitrate is 320 / 0.020 × 8 / 1024 = 125 kbps, which then falls toward the 62.5 kbps G.711 payload rate.

On the sequence chart, row 2 is plotted at 0 (gap 1, in order) and row 3 at +2 (gap 3, two lost). The chart starts at the second packet. Row 1's gap is 0 because there was no previous sequence number, and that row is left off the plot. A row whose sequence number equals the previous row's is gap 0 and is plotted at −1. A repeat of an older sequence number, with a different previous packet, is a negative gap and is plotted as out of order.

## Detection JSON

`rtp_detect --json` and the browser's detect step print one object:

| Field | Meaning |
| --- | --- |
| error | Empty when the file was read. |
| packets_read, sip_packets, rtp_packets, rtcp_packets, stun_packets, dtls_packets | Counts for the whole file. |
| candidates | One entry per RTP stream (4-tuple plus SSRC), and one per STUN, DTLS, or other non-RTP 4-tuple. |

Each candidate:

| Field | Meaning |
| --- | --- |
| key | `udp\|<src ip>:<src port>\|<dst ip>:<dst port>\|<ssrc>`. SSRC is the `0x........` text. STUN, DTLS, and other non-RTP use `stun`, `dtls`, or `other` in place of the SSRC. The process pass selects streams with this exact string. |
| transport | `udp`. |
| src_ip, src_port, dst_ip, dst_port, ssrc | The 5-tuple. |
| kind | `rtp`, `stun`, `dtls`, or `other`. |
| codec | Codec of the payload type with the most packets, as an rtpmap (`opus/48000`, `PCMU/8000`, `H264/90000`). Empty when the payload type is unknown. |
| codec_source | `sdp`, `static_pt`, or `unknown`. Static types follow RFC 3551 (PCMU is 0, PCMA is 8, CN is 13, G722 is 9, H263 is 34, and so on). |
| payload_types | `{pt, codec, codec_source, packets}` for every payload type on the stream. |
| packet_count | RTP packets, or non-RTP datagrams, on this candidate. |
| first_timestamp, last_timestamp | Pcap timestamps, seconds since the Unix epoch. |
| duration_seconds | Last minus first. |
| seq_first, seq_last | First sequence number seen, and the highest after accounting for wrap. −1 when the candidate is not RTP. |
| sequence_gaps | Forward jumps greater than 1. |
| packets_lost_estimate | Sequence span minus the number of distinct sequence numbers, or 0 when the span is smaller. |
| jitter_seconds | RFC 3550 smoothed jitter in seconds, or `null` when the clock is unknown or the stream has one packet. The arrival difference and the timestamp difference are both in seconds before the smoothing (`J += (|D| − J) / 16`). |
| clock_rate | RTP timestamp clock in Hz. This is the second field of the rtpmap. `opus/48000/2` is 48000. A static PCMU is 8000. Video is 90000. Unknown codecs are 0. The value comes from the payload type with the most packets. When `jitter_seconds` is present, the field is the clock that estimate used, which is the first clock seen on the stream. A later change of clock stops the detect jitter update. |
| encoding_parameters | The optional third rtpmap field, as text. For audio this is the channel count, so `opus/48000/2` yields `"2"` and `PCMU/8000/1` yields `"1"`. The string is empty when the rtpmap omits the field. The clock is the second field. |
| rtcp_packets | RTCP packets on this 4-tuple and on the reverse 4-tuple. |
| flags | `{name, reason}`. Names you will see: `few_packets` (under 5), `seq_non_monotonic`, `seq_erratic`, `ts_non_monotonic`, `rtcp_reserved_pt` (payload type 72–76), and on non-RTP rows `stun`, `dtls`, `rtp_version`, `not_rtp`. |
| suspicious | True when `flags` is not empty. |
| selected_by_default | False when the candidate is suspicious. |

A synthetic detect fragment for one stereo Opus stream:

```json
{
  "codec": "opus/48000",
  "codec_source": "sdp",
  "clock_rate": 48000,
  "encoding_parameters": "2",
  "jitter_seconds": 0.001500
}
```

## Process JSON

The browser process result is one object with `error` and `streams`. `rtp_process` writes the same stats into the CSV and the output files; the browser also returns them as JSON. Fields on each stream:

| Field | Meaning |
| --- | --- |
| key, codec, media_kind | The selection key, the codec that was processed, and `audio` or `video`. |
| packets, lost_packets, sequence_errors, duplicates, out_of_order | Packet count, and the sequence-gap totals. A gap above 1 adds `gap − 1` to lost. Any gap other than 1 is a sequence error. Gap 0 is a duplicate. A negative gap is out of order. |
| duration_seconds | Normalized capture time of the last packet. |
| network_jitter_seconds, network_jitter_ms | The last row's **Network Jitter**, in seconds and in milliseconds. |
| network_jitter_rtp_clock | That same jitter divided by the seconds per tick, so it is in timestamp units. |
| rfc3550_jitter_rtp_clock, rfc3550_jitter_ms | The smoothed RFC 3550 estimate. `D` is the capture gap divided by the seconds per tick, minus the timestamp delta. `J += (|D| − J) / 16`. The millisecond value is `J` times the seconds per tick times 1000. |
| drift_seconds | The last row's **Network Drift**. |
| average_bitrate_kbps, payload_bytes | The last bitrate cell, and the total RTP payload bytes. |
| clock_rate | The rtpmap clock in Hz, second field, same rule as detection. `opus/48000/2` is 48000. When the rtpmap has no clock, this is the tick the CSV actually used (8000 for ordinary audio, 90000 for video). |
| encoding_parameters | The third rtpmap field, as text. `"2"` for `opus/48000/2`. Empty when the rtpmap omits it. |
| csv_name, csv | The filename and the full CSV text. |
| media_name, media_base64 | G.711 linear PCM, when that file was produced. |
| payload_name, payload_base64 | Raw RTP payloads concatenated. |
| decode_status, decode_message | `ok`, or the reason audio was not decoded. EVS and EVRC report that decoding is not supported yet. |
| wav_name, wav_sample_rate, wav_channels, wav_base64 | The browser WAV, when decode succeeded. |
| mitigation | Loss-mitigation report. See [Loss mitigation](#loss-mitigation). Absent only on a build from before this report existed. |
| mitigation_csv | The per-loss table for this stream, including its header. The browser offers it as a separate download. |
| dtmf_events | Detected DTMF digits on this stream. Each entry has `event` (0–15), `digit` (`0`–`9`, `*`, `#`, `A`–`D`), `volume` (0–63), `duration` in RTP timestamp units, and `end` when an end-of-event packet arrived. Repeated end packets update the same entry and do not start another digit. The browser lists these on the stream summary. Empty when the stream carried no telephone-event. |
| rtcp | RTCP summary and timeline for this stream. See [RTCP](#rtcp). |
| rtcp_csv | The RTCP timeline for this stream, including its header. The browser offers it as a separate download. |
| quality | E-model R-factor and estimated MOS for this stream. See [Quality](#quality). |

## Loss mitigation

The per-packet CSV columns above do not change. Recovery is a separate report so older readers of those columns keep working.

`rtp_process` writes two extra files in the output directory:

- `mitigation.json` — one object per selected stream.
- `mitigation.csv` — one row per sequence lost on the wire. This is not a per-packet media CSV. Its header is `Stream Key, Sequence, Loss Time (s), NACK Time (s), Recovery Time (s), Technique, Delay (s), Delay Basis, Late`.

The browser process JSON puts the same object on `mitigation` and the same table on `mitigation_csv`. The stream summary shows the counts. The **Mitigation** chart reads `mitigation`, not a new CSV column.

`--playout-ms` sets the lateness window (default `kDefaultPlayoutWindowMs` in `engine/timing.hpp`, 200 ms). The browser uses that same default. A recovery is late when its delay is greater than that window. Delay is measured from the Generic NACK that named the sequence, when one was seen, otherwise from the media packet that revealed the gap. The window is an approximation of a playout buffer for audio and video. It is not a measured jitter-buffer deadline. FlexFEC is the exception: when the flexfec payload's `a=fmtp` includes `repair-window`, that value is the lateness limit for FlexFEC. RTX, RED, ULPFEC, and Opus LBRR keep the playout window. With no repair-window, FlexFEC uses the playout window too.

Wire loss is a media sequence number inside the span of media packets that never arrives as RTP on that SSRC. RTX, ULPFEC, and FlexFEC packets do not fill that hole. A packet recovered in time is credited to the earliest technique. When two techniques arrive at the same time, a full-fidelity recovery is credited ahead of LBRR. Residual loss is wire loss minus those in-time recoveries. A late recovery stays in the residual count and is also counted in `late_recoveries`.

| Field | Meaning |
| --- | --- |
| nack, rtx, red, ulpfec | True when SDP signaled the technique or a matching packet was seen. `nack` is `a=rtcp-fb` with a `nack` token, or a Generic NACK (RTPFB FMT=1) whose media SSRC is this stream. |
| flexfec | True when SDP names `flexfec` or `flexfec-03`, or a packet uses that payload type. `flexfec_decoded` is true when a repair packet for this stream had a mask or row/column header that could be read. Those recoveries are counted. When FlexFEC is only signaled, `flexfec_decoded` stays false and nothing is counted. |
| opus_inband_fec | True when an Opus fmtp in the same media section has `useinbandfec=1`. `opus_inband_fec_counted` is true when a lost sequence had a following packet whose first SILK frame carried the LBRR flag, including when that recovery was late. The flag is the bit after the VAD flags in the first byte of the first SILK frame, not the TOC byte. CELT-only packets have no LBRR. |
| media_packets | Primary media packets, including RED packets. RTX and FEC payload types are not in this count. |
| wire_lost | Media sequence numbers missing on the wire. |
| nack_packets | RTCP packets that carry a Generic NACK for this SSRC. |
| nack_requests | Sequence numbers named by those NACKs. The PID counts as one, and each set bit in the BLP counts as one (RFC 4585: the least significant bit is the packet after the PID). Repeats are counted again. |
| rtx_received | RTX packets for this stream. The original sequence is the first two bytes of the RTX payload. The RTX SSRC comes from `a=ssrc-group:FID` (media SSRC, then RTX SSRC) or, without that group, from the RTX payload type's `apt` on the same 4-tuple. |
| recovered_rtx, recovered_red, recovered_fec, recovered_lbrr, recovered | Lost sequences recovered in time. RED (RFC 2198) matches a redundant block's timestamp to the missing packet. ULPFEC (RFC 5109) counts a loss when one FEC packet's mask covers it and every other sequence in that mask is known. A received packet is known. A packet recovered by RTX, RED, or another ULPFEC packet is known only when that recovery is no later than the playout deadline of the packet being repaired. The masks are tried again until no further packet can be recovered, so overlapping masks can fill more than one loss. FlexFEC counts the same way: a packet recovered by RTX, RED, ULPFEC, or an earlier FlexFEC pass is known only when that recovery is no later than the deadline of the packet being repaired. That deadline is the SDP repair-window when the session has one, and the playout window otherwise. Those in-time recoveries are included in `recovered_fec`. Opus LBRR counts a loss when the next sequence arrives in time and carries in-band FEC for it. Those in-time recoveries are `recovered_lbrr`, not `recovered_fec`, because the copy is low-bitrate. `recovered` is the sum of the in-time techniques. The per-loss Technique is `rtx`, `red`, `fec`, `FlexFEC`, or `LBRR`. |
| late_recoveries | Lost sequences whose only recovery arrived after the lateness limit. That limit is the playout window, except FlexFEC uses the SDP repair-window when one is present. |
| residual_lost | `wire_lost` minus `recovered`. With no mitigation this equals `wire_lost`. |
| series | Cumulative wire loss and residual loss at each change, in the same capture-time zero as the CSV. |
| flexfec_repair_window, flexfec_repair_window_s | True when a decoded FlexFEC repair for this stream carried an SDP `repair-window`. The value is that window in seconds. It is the FlexFEC lateness limit. Both stay false and 0 when the session has no repair-window. |
| recoveries | One marker per credited recovery: time, sequence, `rtx` / `red` / `fec` / `FlexFEC` / `LBRR`, delay, `nack` or `loss`, and `late`. |
| rtx_delays_s | Delay of every RTX packet that names a lost sequence, including late ones and ones that were not the credited technique. |
| gaps | One row per media sequence gap that contains wire loss: `prev_t`, `t` (the packet that revealed the gap), `lost`, `recovered`, `late`, `residual`. The loss-burst list uses `t` to say how much of a burst was recovered. |
| notes | Limits that apply to this stream, including the playout approximation and any detected-only technique. |

An invented 20 ms stream loses sequences 13 and 14. A Generic NACK names both. RTX for 13 arrives 40 ms after the NACK, and RTX for 14 arrives 300 ms after it. With the default window the report is wire loss 2, recovered by RTX 1, late 1, residual 1. Shortening the window with `--playout-ms 10` makes the 40 ms RTX late as well, so residual loss is 2.

### FlexFEC

FlexFEC repair packets are a separate SSRC. They do not fill a media sequence hole by themselves. A repair packet is tied to the media SSRC by `a=ssrc-group:FEC-FR` (media SSRC, then repair SSRC) on the same m-line, and by the flexfec payload type. `a=fmtp` `repair-window` is read in microseconds. When a decoded repair packet for this stream carried it, that window is the FlexFEC lateness limit and the note quotes it in milliseconds. A repair that arrives inside the repair-window counts even when it is later than `--playout-ms`. A repair that arrives after the repair-window stays late even when it is inside the playout window. With no repair-window, FlexFEC lateness uses the playout window.

`a=rtpmap` `flexfec-03` is the WebRTC header (draft-ietf-payload-flexible-fec-scheme-03). `flexfec` and any other `flexfec-*` name use RFC 8627. The two headers differ:

| | RFC 8627 | flexfec-03 (WebRTC) |
| --- | --- | --- |
| Protected SSRCs | RTP CSRC list, one SN base and mask per CSRC. An empty CSRC list is used only when FEC-FR names exactly one media SSRC for that repair stream. | `SSRCCount`, then each SSRC, SN base, and mask in the payload. |
| R and F | R=0 F=0 is the flexible mask. R=0 F=1 is fixed columns L and rows D. R=1 F=0 retransmits one packet and is counted. R=1 F=1 is ignored. | Same R=0 modes. R=1 is ignored, which is what WebRTC does. |
| K bit | K=1 means another mask block follows. Lengths are 15, 46, and 110 bits. The third block has no K bit. | K=1 means this block is the last. Lengths are 15, 46, and 109 bits. |
| Mask bit 0 | Protects SN base. | Protects SN base. The draft text says SN base + 1; WebRTC protects SN base, and that is what is counted. |

F=1 with D=0 or D=1 is a row of L packets, SN base through SN base + L − 1. F=1 with D>1 is a column of D packets stepped by L. L=0 is ignored. Draft-03's prose includes one extra packet on a row; that extra packet is not counted, and WebRTC does not send F=1.

A repair packet recovers one lost media packet when exactly one protected packet, across every SSRC in that packet, is still missing and every other protected packet is known. A received packet is known. A packet recovered by RTX, RED, ULPFEC, or an earlier FlexFEC pass is known only when that recovery is no later than the deadline of the packet being repaired. That deadline is the repair-window when SDP has one, and the playout window otherwise. ULPFEC uses the same rule with the playout window. The masks are tried again after each recovery, so a row and a column can fill two losses. The recovery time is the later of the repair packet and the packets it depends on. Delay is from the NACK that named the sequence, or from the media packet that revealed the loss. A mask that still has two or more holes recovers none of them.

### Opus in-band FEC

LBRR recovers the previous sequence, not an arbitrary hole. The following packet has to arrive as media (or as the primary block of a RED packet whose payload type is Opus) and its first SILK frame has to carry the flag. A packet that arrives after the playout window is a late recovery. It is not full fidelity: the redundant frame is a low-bitrate encoding, so the count is `recovered_lbrr` and the Technique is `LBRR`.

### What is still not counted

The payload bytes of a recovered packet (only the sequence is counted); a flexfec-03 retransmission; an RFC packet with R=1 and F=1; a protected SSRC that is not in the capture (that mask is left unused). ULPFEC still recovers nothing from a mask that has two or more holes at the same time. Iteration helps once another mask, or an RTX or RED recovery that arrives by the playout deadline, has filled one of those holes. A recovery that arrives after that deadline does not fill the hole.

## Charts

After **Process**, each audio or video stream has an event list and four tabs. The list is congestion events and loss bursts, computed in the browser from the shared CSV columns, plus how much of each burst the mitigation report recovered. The per-packet CSV columns do not change. The first three tabs read those columns by header name. The Mitigation tab reads the `mitigation` object. A stream with no CSV rows shows "This stream has no per-packet CSV to chart." Shaded windows are explained in [Congestion and loss highlights](#congestion-and-loss-highlights).

The chart clock is `clock_rate` when that value is at least 1000 Hz. Opus with no clock still uses 48 kHz. Otherwise the chart takes a ratio from a CSV row that has both an RTP time delta and a timestamp delta, and if that is missing it uses 90 kHz for video and 8 kHz for audio.

### RTP vs capture

Tab **RTP vs capture**.

The upper plot is **RTP Time Normalized (s)** against **Network Time Normalized (s)**. The dashed line is capture time = RTP time. A stream whose clocks agree stays on that line.

The lower plot is capture time minus RTP time, in milliseconds. That is **Network Drift** times 1000. The summary quotes the RTP clock and the value of this difference at the last packet.

Read the lower plot for drift. A steady climb is the capture clock running ahead of the RTP clock. A steady fall is the capture clock running behind. The usual cause is the machine: the capture host's clock, or the sender's scheduler. A true media-clock problem is the rare case. A step, rather than a ramp, is a timestamp jump or a burst of loss, which you can confirm on the sequence chart at the same capture time. Amber and red bands are the same congestion events and loss bursts as the other charts.

### Sequence gaps

Tab **Sequence gaps**.

Each point is **Sequence Gap** minus 1, plotted at the packet's normalized capture time. The summary counts lost packets, out-of-order packets, and duplicates.

| What you see | Sequence Gap | Plotted at | Meaning |
| --- | --- | --- | --- |
| In order, grey markers | 1 | 0 | The next sequence number. |
| Lost, red stems | greater than 1 | gap − 1 | That many packets are missing. A gap of 3 is a stem at +2. |
| Out of order, orange stems | negative | gap − 1 | The sequence went backwards. |
| Duplicate, purple stems | 0 | −1 | This sequence number repeats the previous packet. |

Hover a stem for the count or the sequence number. The 16-bit wrap is already applied in the Sequence Gap column, using the quarter-range rule above. A single tall stem is a loss burst or a reset. A scatter of orange stems around 0 is reordering. Purple stems at −1 are duplicates, which a jitter buffer will drop and which still count as sequence errors in the summary. A red band is a loss burst of at least two packets, and an amber band is a congestion window. One isolated lost packet stays a stem with no band.

### Jitter

Tab **Jitter**. Video has two modes, **Packets** and **Frames**. Audio has Packets only.

**Packets.** The upper plot is the capture gap since the previous packet, **Network Time Delta** in milliseconds. The lower plot is the RFC 3550 smoothed jitter in milliseconds, on its own scale, computed as in the process JSON. A steady upper line at the packet period (20 ms for a 20 ms codec) with a lower line of a millisecond or two is a healthy audio stream. Spikes on the upper line are late packets. A spike that lines up with a red stem on the sequence chart is loss. A spike with an orange stem is reordering: the late packet and the early packet both distort one interval.

Video packets of one frame share an RTP timestamp and arrive together, a fraction of a millisecond apart. The next frame arrives one frame period later. The Packets view shows that burst, so the inter-arrival plot looks like a comb even when the frames themselves are periodic. **Network Jitter** on those rows equals the capture gap whenever the timestamp delta is 0, which is why the CSV jitter column looks large on the first packet of a frame and near zero on the rest.

**Frames** (video only). Packets are grouped by RTP timestamp in arrival order. A marker bit closes the frame immediately, so the next packet starts a new frame even when it repeats the timestamp. The frame's time is its last packet. The solid line is that packet's capture time minus the previous frame's last packet, in milliseconds. The dashed line is the same pair measured on the RTP timestamps. Hover shows how many packets were in the frame.

Read Frames for the picture rate. A solid line that sits on the dashed line is frames arriving when the timestamps say they should. A solid line wandering around a steady dashed line is capture jitter at frame scale, which is the jitter a de-jitter buffer has to absorb. A solid spike with a flat dashed line is a late frame. A dashed line that jumps is a timestamp gap, usually a lost frame, and the sequence chart should show a loss at the same time.

Amber bands are congestion and red bands are loss bursts. On video the congestion test uses the frame intervals, so the packet comb is not shaded just because packets inside one frame arrive together.

Switching between Packets and Frames resets a zoom you made by hand. A zoom opened from the event list is kept. See [Navigating charts](#navigating-charts).

### Congestion and loss highlights

The list above the tabs is one row per event, plus a summary line. Amber shading is congestion. Red shading is a loss burst. Both are drawn on the jitter chart (Packets and Frames), the sequence chart, and both plots of RTP vs capture. The shading is a time window, not a new series.

This is computed in `detectEvents` in `web/charts.js` from the columns the charts already read. Nothing is added to the CSV. A later pass can add another kind of event by extending that function; the charts shade and list whatever `events` contains.

#### What is compared

Audio, and any stream that is not video, uses each packet after the first.

- Inter-arrival is **Network Time Delta**.
- RFC 3550 jitter is the same running estimate as the lower jitter plot. There is no CSV column for it.

Video uses one point per frame, the same grouping as the Frames view. A frame ends when the RTP timestamp changes or the marker bit is set, and the time is the last packet of the frame. The inter-arrival is the gap between those last packets. The RFC 3550 estimate is updated from that frame gap and the frame's RTP timestamp gap. Packets of one frame are a millisecond or so apart, and the next frame waits about a frame period, so the packet inter-arrival plot is a comb even when the frames are steady. That comb is not a congestion signal. A delay that moves the last packet of a frame does show up, because that is the frame time.

#### Baseline

Each series is compared with the stream's own median and MAD. The MAD is the median absolute deviation, unscaled. A point is above the baseline when it is greater than `median + k × scale`. The scale is the largest of the MAD, a fraction of the median, and an absolute floor. The floor is what keeps a perfectly flat stream from flagging a one-sample wobble.

| Signal | k | Fraction of the median | Absolute floor |
| --- | ---: | ---: | ---: |
| Inter-arrival | 6 | 0.35 | 5 ms |
| Extra delay | 6 | 0.50 | 8 ms |
| RFC 3550 jitter | 8 | 0.50 | 2 ms |

Extra delay is the inter-arrival minus the RTP timestamp gap, and only when the timestamp did not go backwards. An inter-arrival spike counts only when the extra delay is also above its own baseline. A clean sequence gap stretches the capture gap, and the timestamp gap grows by about the same amount, so the extra delay stays small. That gap is loss, not congestion. A timestamp that steps backwards is a reorder. It does not count as an inter-arrival spike. The RFC estimate can still rise on that packet, because the estimate uses the absolute error.

On a flat 20 ms audio stream the inter-arrival has to pass about 62 ms, and the extra delay about 48 ms. A capture gap of 40 ms stays under that. A gap of 140 ms against a 20 ms timestamp step is an event. A couple of milliseconds of ordinary jitter stays under it. On a flat 33 ms video frame interval the frame gap has to pass about 103 ms, so a steady frame period, including the usual intra-frame burst, is not an event.

The RFC estimate moves by one sixteenth of the error on each step. One late packet can clear the inter-arrival rule while the RFC peak is only a few milliseconds: a 140 ms gap against a 20 ms step leaves an RFC peak of 7.5 ms. A run of moderately late packets can clear the RFC rule without any single gap clearing the inter-arrival rule. Either one is enough. The row says which one fired.

Congestion is not tested until the stream has 8 intervals. The median would not mean a baseline before that. Loss bursts do not wait for 8 intervals.

A stream that is late the whole way has a high median. The test looks for spikes above that stream, not for a fixed good jitter number. Uniform delay is drift or a slow path. The RTP vs capture chart shows that, and it does not become a list of events.

#### How spikes become an event

Spikes within `max(100 ms, 3 × the median interval)` are one event. The window starts at the packet or frame before the first spike and ends at the last spike. The event keeps the peak RFC jitter in the window, the peak inter-arrival, and how many packets the sequence gaps lost inside the window.

#### Loss bursts

A **Sequence Gap** above 1 loses `gap − 1` packets. That is the same rule as the sequence chart. A later out-of-order packet does not erase the gap. Gaps whose previous packet falls within `max(100 ms, 4 × the median interval)` of the previous gap's end form one cluster. The median interval is the same one the congestion test uses: packet period for audio, frame period for video.

A cluster is listed when it loses at least 2 packets. That can be one gap of 3 or more, or several smaller gaps close together. One isolated lost packet stays a red stem and is not a burst. Burst length is the number of lost packets. The count is the number of gaps in the cluster. The window starts at the packet before the first gap and ends at the last gap's packet.

When the stream has a mitigation report, each loss-burst row adds how many of those packets were recovered in time and how many remain. The summary line adds `burst packets recovered N of M, residual R`. A gap counts toward the burst when the packet that revealed it falls inside the burst window. That is the same window as the red band. An invented burst of 2 lost packets with 1 RTX recovery in time reads `recovered 1 · residual 1` on the row and `burst packets recovered 1 of 2, residual 1` on the summary.

#### Reading the summary

When nothing is listed the line is "No congestion events or loss bursts." If there are bursts and no congestion window, the line starts with "No congestion events" and leaves out the duration and the peaks.

When something is listed the line has:

| Piece | Meaning |
| --- | --- |
| Congestion count | How many congestion windows. |
| Total | Sum of those windows' lengths. Not the loss-burst lengths. |
| Worst peak | The highest RFC 3550 value inside any congestion window, in milliseconds. |
| Worst inter-arrival | The longest inter-arrival inside any congestion window. |
| Loss bursts | How many bursts. |
| Loss % | Packets lost inside any listed event, divided by received packets plus those lost packets. An isolated lost packet that was not listed is left out of both the numerator and the denominator. A packet that sits in both a congestion window and a burst is counted once. |

Click a row to zoom every chart to that window, with context on either side: the padding is 60% of the window, and at least 40 ms. Switching tabs keeps the zoom. **Reset view**, double-click, a drag across the plot, or a zoom or pan while the chart is active clears the selection and the remembered zoom. Switching Packets and Frames keeps an event zoom and clears a zoom you made by hand. Scrolling the page does not.

Invented 20 ms PCMU, 60 received packets. The packet at index 20 arrives 140 ms after the previous packet, and the timestamp only steps 20 ms. That is one congestion event, 140 ms long, peak RFC jitter 7.5 ms, inter-arrival 140 ms, no packets lost in the window. The packet at index 40 is a clean gap of 5: the capture gap and the timestamp gap are both 100 ms, so it is not congestion. The burst length is 4 packets and the count is 1 gap. Loss % is `4 / (60 + 4) = 6.25%`, shown as 6.3%. The summary reads: `1 congestion event · 140 ms total · worst peak 7.5 ms · worst inter-arrival 140.0 ms · 1 loss burst · loss 6.3%`.

### Navigating charts

Two-finger scrolling on a trackpad, and an ordinary mouse wheel, scroll the page even when the pointer rests on a chart. Pausing over the chart does not change that. The chart does not zoom from that gesture, and the page is not asked to ignore it.

Zoom happens on a deliberate action.

Drag across the plot to zoom to that time range. A rectangle follows the pointer across every panel. The drag has to move at least a few pixels in time. A click without that drag does not change the range. Double-click the plot, or press **Reset view**, to fit all of the data again.

Click the chart to make it active. A blue outline appears, with the hint "Pinch/scroll to zoom · Esc to release". Only then do these gestures change the chart:

- A trackpad scroll or mouse wheel zooms both axes around the pointer. Wheel up narrows the range. Wheel down widens it. The step follows the wheel distance, so a small trackpad move is a small zoom. One event changes the visible range by at most 10%.
- A sideways scroll pans in time. Hold Shift and scroll to pan both axes.
- A pinch zooms. A trackpad pinch arrives as a wheel event with Ctrl set, and Safari also sends gesture events. A two-finger pinch on a touchscreen does the same while the chart is active.

Press Esc, click outside the chart, or scroll the chart fully off screen to leave the active state. Plain scrolling then moves the page again.

A pinch over a chart that is not active does not zoom the chart. That gesture is cancelled so the browser does not zoom the whole page either. One-finger touch scrolling still moves the page: the chart uses `touch-action: pan-y`, including while it is active, and a two-finger pinch is the touch zoom.

Clicking an event in the list still zooms every chart to that window. The details are in the highlights section above. That shared zoom stays when you switch tabs. It clears when you reset, double-click, drag a new range, or zoom or pan while the chart is active.

Hover snaps to the nearest point. The tip shows the capture time, each series at that time, and a note when the point has one: lost count, duplicate sequence, out-of-order sequence, or the number of packets in a video frame. On a line, the hit area is wide in time and the tip includes every series that has a point at that x. On stems and markers, the pointer has to be near the point.

### Mitigation

Tab **Mitigation**. Audio and video.

This tab reads the [loss-mitigation report](#loss-mitigation), not a column of the per-packet CSV. The summary repeats wire loss, residual loss, recoveries by RTX, RED, FEC, and LBRR, late recoveries, NACK requests, and, when a listed loss burst overlaps the report, how much of that burst was recovered. The stream card lists the same LBRR count, and the FlexFEC repair window when SDP provided one.

**Loss.** The red line is cumulative packets lost on the wire. The green line is cumulative residual loss after recoveries that arrived inside the lateness limit. A marker sits on the red line at the capture time of a recovery. Blue is RTX, purple is RED, teal is ULPFEC or FlexFEC, rose is Opus LBRR, and grey is a recovery that arrived too late to be counted. Amber and red bands are the same congestion events and loss bursts as the other charts. Hover a marker for the sequence, the technique, the delay, and whether the delay was measured from a NACK or from the packet that revealed the loss.

**RTX delay.** Stems are a 20 ms histogram of `rtx_delays_s`. The dashed vertical line is the playout window (`kDefaultPlayoutWindowMs` in `engine/timing.hpp`, 200 ms) unless `rtp_process --playout-ms` changed it. Stems to the left of the line arrived in time. Stems on or to the right of it are late. A stream with no RTX for a lost sequence is an empty histogram with the window still drawn.

FlexFEC uses the same teal markers as ULPFEC, and the hover names `FlexFEC`. Opus LBRR uses the rose markers, and the hover names `LBRR`. The caption repeats the report notes. When the report has a FlexFEC repair-window, the caption quotes that window as the FlexFEC lateness limit. The RTX histogram's dashed line stays the playout window.

## Adding a chart

Charts are registered in `web/charts.js`. The page calls `RtpCharts.mount` after this file loads. Add another chart from the page, or from a script loaded after it, with `RtpCharts.registerChart`. Registering an id that already exists replaces that chart. `RtpCharts.unregisterChart(id)` removes one.

```js
RtpCharts.registerChart({
  id: "bitrate",
  title: "Bitrate",
  appliesTo: function (stream) { return stream.media_kind === "video"; },
  build: function (stream, samples) {
    return {
      summary: samples.length + " packets",
      caption: "Average bitrate column from the CSV.",
      plots: [{
        xLabel: "Capture time (s)",
        yLabel: "kbps",
        series: [{
          name: "Bitrate",
          color: "#1f4b99",
          kind: "line",
          points: samples.map(function (sample) {
            return { x: sample.captureS, y: sample.bitrateKbps };
          }),
        }],
      }],
    };
  },
});
```

`appliesTo` decides which streams get a tab. Omit it and the tab is shown for every stream. `build(stream, samples)` returns the model the canvas draws.

`samples[]` comes from the CSV, one object per row that has both normalized times. The fields are `index`, `captureS`, `rtpS`, `seqGap`, `interarrivalS`, `timestamp`, `timestampDelta`, `rtpDeltaS`, `marker`, `sequence`, `payloadSize`, `bitrateKbps`, and, on a clear Opus CSV, `opusMode`, `opusBandwidth`, `opusSampleRateHz`, `opusFrameDurationMs`, `opusChannels`. Numeric cells are numbers. A cell that is not a number, such as Opus Coding Mode, stays text.

A plot series `kind` is `"line"` (the default), `"markers"`, or `"stems"`. Set `dash` to a pattern such as `[5, 4]` for a dashed line. A point is `{x, y, note}`. Guides are `{type: "identity"}` for the y = x line, `{type: "horizontal", y, label}` for a horizontal line, and `{type: "vertical", x, label}` for a vertical line. Bands are `{x0, x1, color, swatch, label, kind}` and shade that capture-time span on the plot. `color` is the translucent fill. `swatch` is the solid color used in the legend. The built-in charts set bands from `detectEvents`.

Set `modes` to `[{id, label, plots}]` when one chart has more than one view. The jitter chart does this for video frames. The mode buttons show when there are two or more modes. Set `focus` to `{x0, x1}` to open the chart zoomed to that span. The event list does this when a row is clicked. Drag-select, pinch, and the wheel live in the canvas. The wheel and a pinch zoom only while that chart is active, so a plain scroll still moves the page.

To chart a CSV column that is not in the list above, add the header text to `COLUMN_FIELDS` in `web/charts.js`. The header has to match the engine, including the two spaces before `Network Time Delta Normalized Sum (s)`. A column that is not listed is ignored. The video-only columns are in that category today.

## RTCP

The per-packet CSV columns stay the same. RTCP is a separate report so older readers of those columns keep working.

`rtp_process` writes two extra files in the output directory:

- `rtcp.json` — one object per selected stream.
- `rtcp.csv` — one row per correlated RTCP marker. Its header is `Stream Key, Time (s), Kind, Media SSRC, Fraction Lost, Cumulative Lost, Reported Jitter, RTT (s), Detail`.

The browser process JSON puts the same object on `rtcp` and the same table on `rtcp_csv`. The stream summary shows the counts. The **RTCP** chart reads `rtcp`, not a new per-packet CSV column.

A report is correlated to a stream when its media SSRC is the SSRC in that stream's key. Sender reports match the sender SSRC. Receiver-report blocks match the source SSRC in the block. PLI and Generic NACK match the media SSRC. FIR matches the SSRC in each feedback control entry. An empty receiver report has no source SSRC, so it is not attached to a stream.

Round-trip time uses the capture clock on both ends. The report block is paired with the sender report from that SSRC whose NTP middle 32 bits equal the block's LSR. RTT is the receiver report capture time, minus that sender report capture time, minus DLSR converted from 1/65536 second units. A block with LSR 0, no matching sender report in the capture, or a negative result does not produce an RTT sample. The sender's NTP clock does not have to match the capture clock. Receiver-reported fraction lost is the last block's fraction divided by 256. Cumulative lost is the 24-bit signed count from that block. Reported jitter stays in RTP timestamp units, and the millisecond value divides by the stream clock rate.

| Field | Meaning |
| --- | --- |
| packets | RTCP packets correlated to this stream. |
| sender_reports, receiver_reports | SR packets from this SSRC, and RR packets with a block for this SSRC. |
| pli, fir, nack | PLI, FIR, and Generic NACK packets for this SSRC. |
| have_rtt, rtt_count, rtt_last_seconds, rtt_min_seconds, rtt_max_seconds | RTT samples from report blocks whose LSR matches a sender report in the capture and whose capture-time result is not negative. |
| have_receiver_report, fraction_lost, cumulative_lost, reported_jitter, reported_jitter_ms | The last report block for this SSRC. |
| markers | Timeline rows: `sr`, `rr`, `rtt`, `pli`, `fir`, and `nack`. `time_seconds` is seconds since the first packet of the capture. |

## Quality

Each processed stream gets an estimated transmission rating from the ITU-T G.107 (06/2015) E-model. `rtp_process` writes `quality.json` and `quality.csv`. The browser process JSON puts the same object on `quality`, and the stream summary shows the R-factor, the estimated MOS, and whether the RTT was measured or assumed.

The score is for audio only. Video streams, and audio codecs with no published narrowband planning values, set `available` to false and give a `reason`. The score is an estimate from the capture. It is not a listening-test MOS.

G.107 equation 7-1 is `R = Ro - Is - Id - Ie-eff + A`. Loudness, noise, echo, and the advantage factor stay at the G.107 default values. With those defaults and no delay or codec impairment, G.107 gives `R = 93.2`. This implementation therefore uses:

`R = 93.2 - Idd - Ie-eff`

`Idd` is the G.107 absolute-delay impairment, equations 7-27 and 7-28, with the default delay-sensitivity class `sT = 1` and `mT = 100` ms. `Idd` is 0 when the one-way delay is at most 100 ms.

`Ie-eff` is G.107 equation 7-29:

`Ie-eff = Ie + (95 - Ie) * Ppl / (Ppl / BurstR + Bpl)`

`Ppl` is the residual packet-loss percentage after mitigation: `100 * residual_lost / (packets + residual_lost)`. That is loss still missing after RTX, RED, FEC, and LBRR. If the stream has no media packets to count and an RTCP receiver report is present, `Ppl` uses that report's fraction lost and `loss_source` is `rtcp`. Otherwise `loss_source` is `residual`.

`BurstR` is 1 when there is no residual loss. Otherwise it is the mean residual burst length divided by the mean burst length expected for random loss, `1 / (1 - Ppl/100)`, and not less than 1. A burst is one sequence gap whose residual count is above zero.

Estimated MOS uses G.107 Annex B: `1` below `R = 0`, `4.5` above `R = 100`, and otherwise `1 + 0.035*R + R*(R-60)*(100-R)*7e-6`.

One-way delay, in milliseconds, is half the RTT, plus twice the measured network jitter, plus packetization delay. The doubled jitter is an estimated jitter-buffer delay, not a measured buffer. Packetization delay is assumed to be 20 ms. When RTCP produced an RTT sample, `rtt_source` is `measured` and that last RTT is used. Otherwise `rtt_source` is `assumed` and the RTT is 0 s, the G.107 default absolute delay. The capture jitter is used when the stream has packets. RTCP reported jitter is used only when the capture jitter is missing.

Codec values are ITU-T G.113 (09/2024) provisional planning values:

| Codec | Ie | Bpl | Source |
| --- | --- | --- | --- |
| PCMU, PCMA | 0 | 4.3 | Table I.4, G.711, 10 ms, no packet-loss concealment. The G.711 path here does not conceal loss. Table I.4 does not list a 20 ms no-concealment row. |
| G729 | 11 | 19.0 | Table I.4, G.729 Annex A with Annex B. The capture does not say whether VAD was used. |
| G723 | 15 | 16.1 | Table I.4, G.723.1 with Annex A. |
| GSM, GSM-FR | 20 | none | Table I.1, GSM 06.10. A stream with loss is left unscored because Table I.4 has no Bpl for it. |

Opus, G.722, AMR, iLBC, Speex, and other codecs without a narrowband Table I.4 pair are left unscored. G.722 is wideband and is outside this narrowband model.

`within_model` is false when loss is above the G.107 permitted 20 percent, or when `BurstR` is above 2 and loss is at least 2 percent. Those notes are included on the report. G.113 recommends the burst-ratio term only when `Bpl` is at least 16, so a bursty G.711 score carries that note as well.

| Field | Meaning |
| --- | --- |
| available, reason | Whether a score was computed, and why not. |
| r_factor, mos | The transmission rating and the estimated MOS. |
| ie, bpl, ie_eff, idd | The codec impairment, robustness, effective impairment, and delay impairment used. |
| ppl_percent, burst_r, loss_source | Loss percentage, burst ratio, and whether loss came from residual capture loss or an RTCP fraction. |
| jitter_ms, jitter_source | Jitter used, and whether it came from the capture or an RTCP report. |
| rtt_seconds, rtt_source | RTT used. `measured` or `assumed`. |
| one_way_delay_ms, jitter_buffer_ms, packetization_ms, packetization_source | The delay terms that feed `Idd`. |
| within_model, notes | Whether the inputs sit inside the published range, and the assumptions that were applied. |
