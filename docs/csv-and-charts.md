# CSV files, JSON fields, and charts

`rtp_process` and the browser **Process** button write one CSV per RTP stream. The charts on the browser page read that CSV. This page lists every column, the detect and process JSON fields, and how to read each chart.

Numbers in the examples are invented so the arithmetic is easy to check. They are not from a capture.

## Which file you get

A stream is one direction: source IP, source port, destination IP, destination port, and SSRC. The file name starts with the session number (four digits), then the 5-tuple and the payload type of the first packet:

```text
0000_s_10.1.0.1_40000_d_10.1.0.2_40002_pt111.opus-48000-1.csv
```

`rtp_process` and the macOS app name an audio file `.{codec}-{playback rate}-{channels}.csv`. The codec text is the part before the first slash. An Opus file from `rtp_process` always uses channel count 1, because the decoded PCM is downmixed to mono. The browser uses the same pattern for audio and video. A codec override of `opus/48000/2` makes the browser file `opus-48000-2`. With no override the browser channel count stays 1. Those filename numbers are the playback rate and the channel count used for the WAV. They are separate from the per-packet **Opus Channels** column, and separate from the RTP timestamp clock.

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

The audio header always ends with these six names. `rtp_process` appends the six values only on a telephone-event packet (RFC 4733, the layout still called RFC 2833 in the header). Ordinary audio rows stop after the bitrate, or after the Opus cells. The browser keeps the six names in the header so the Opus columns stay in the same place, and it does not append the six values.

| Column | What is written on a telephone-event row |
| --- | --- |
| RFC2833 Event | Quoted `"(N) <name>"` for a known event (DTMF 0–9, `*`, `#`, A–D, fax tones, line tones), or `"Unknown Event N"`. |
| RFC2833 End of Event | 1 when the end bit is set, otherwise 0. |
| RFC2833 Duration | The 16-bit duration, in RTP timestamp units. |
| RFC2833 Event Volume | The 6-bit volume field, 0–63. |
| Comfort Noise Level | Written as 0. A CN packet (RFC 3389) has a level, the low 7 bits of the first payload byte, negated. The six trailing columns are appended only on telephone-event packets, and a CN packet is a different codec, so that level is dropped. |
| Abs Mean | Written as 0. |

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

## Charts

After **Process**, each audio or video stream has an event list and three tabs. The list is congestion events and loss bursts, computed in the browser from the shared CSV columns. The engine and the CSV do not change. The tabs read those same columns by header name. A stream with no CSV rows shows "This stream has no per-packet CSV to chart." Shaded windows are explained in [Congestion and loss highlights](#congestion-and-loss-highlights).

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

Switching between Packets and Frames resets a zoom you made with the wheel or by dragging. A zoom opened from the event list is kept.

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

Click a row to zoom every chart to that window, with context on either side: the padding is 60% of the window, and at least 40 ms. Switching tabs keeps the zoom. **Reset view**, the wheel, or a drag clears the selection and the remembered zoom. Switching Packets and Frames keeps an event zoom and clears a zoom you made by hand.

Invented 20 ms PCMU, 60 received packets. The packet at index 20 arrives 140 ms after the previous packet, and the timestamp only steps 20 ms. That is one congestion event, 140 ms long, peak RFC jitter 7.5 ms, inter-arrival 140 ms, no packets lost in the window. The packet at index 40 is a clean gap of 5: the capture gap and the timestamp gap are both 100 ms, so it is not congestion. The burst length is 4 packets and the count is 1 gap. Loss % is `4 / (60 + 4) = 6.25%`, shown as 6.3%. The summary reads: `1 congestion event · 140 ms total · worst peak 7.5 ms · worst inter-arrival 140.0 ms · 1 loss burst · loss 6.3%`.

### Zoom, pan, and hover

The wheel zooms both axes around the cursor. Wheel up narrows the range. Wheel down widens it, by a factor of 1.15 each step. Drag pans. Double-click the plot, or press **Reset view**, to fit all of the data again. Clicking an event in the list zooms to that window; the details are in the highlights section above.

Hover snaps to the nearest point. The tip shows the capture time, each series at that time, and a note when the point has one: lost count, duplicate sequence, out-of-order sequence, or the number of packets in a video frame. On a line, the hit area is wide in time and the tip includes every series that has a point at that x. On stems and markers, the pointer has to be near the point.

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

A plot series `kind` is `"line"` (the default), `"markers"`, or `"stems"`. Set `dash` to a pattern such as `[5, 4]` for a dashed line. A point is `{x, y, note}`. Guides are `{type: "identity"}` for the y = x line and `{type: "horizontal", y, label}` for a horizontal line. Bands are `{x0, x1, color, swatch, label, kind}` and shade that capture-time span on the plot. `color` is the translucent fill. `swatch` is the solid color used in the legend. The built-in charts set bands from `detectEvents`.

Set `modes` to `[{id, label, plots}]` when one chart has more than one view. The jitter chart does this for video frames. The mode buttons show when there are two or more modes. Set `focus` to `{x0, x1}` to open the chart zoomed to that span. The event list does this when a row is clicked.

To chart a CSV column that is not in the list above, add the header text to `COLUMN_FIELDS` in `web/charts.js`. The header has to match the engine, including the two spaces before `Network Time Delta Normalized Sum (s)`. A column that is not listed is ignored. The video-only columns are in that category today.
