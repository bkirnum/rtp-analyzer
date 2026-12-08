#pragma once

// One playout default and the two comparison epsilons used with it.
// kDefaultPlayoutWindowMs is what `rtp_process --playout-ms` prints and uses
// when the flag is omitted. kDefaultPlayoutWindowS is that window in seconds
// for MitigationOptions and ProcessRequest. kLatenessToleranceS makes a
// recovery at the deadline count as in time. kTimeTieToleranceS treats two
// recovery timestamps as the same instant.

inline constexpr int kDefaultPlayoutWindowMs = 200;
inline constexpr double kDefaultPlayoutWindowS = kDefaultPlayoutWindowMs / 1000.0;
inline constexpr double kLatenessToleranceS = 1e-6;
inline constexpr double kTimeTieToleranceS = 1e-12;
