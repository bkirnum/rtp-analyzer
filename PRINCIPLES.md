# rtp-analyzer design principles

Durable rules agents use to make decisions without asking. When two rules conflict, the earlier one wins.

## 1. Never commit real call data
- No employer-owned or real customer call captures in the repo, issues, PRs, or CI logs. Ever.
- Test fixtures are synthetic only: generated at build/CI time, using RFC 5737 (IPv4) and RFC 3849 (IPv6) documentation addresses.
- Every synthetic scenario is registered in the synthetic call manifest.

## 2. Native and browser must agree
- The native engine and the WebAssembly build in `web/` produce the same results for the same input (same samples, same CSV columns, same detected digits).
- Any engine change rebuilds and commits `web/rtp_detect.wasm`, and CI proves parity.

## 3. Fix bugs where they start, then make them impossible
- Trace a wrong output back to the first place the data went wrong and fix it there, not downstream.
- Every fixed bug gets a regression scenario. Every repeated weed gets an automated guard (a compiler flag, a `tests/check_*.py` script, or a type) rather than a comment.

## 4. Decide from what the capture actually shows
- Prefer what was observed on the wire (the codec seen on that stream, the real clock rate) over what signaling (SDP) claims.
- Keep streams separate unless they are provably the same stream (for example, simulcast layers stay separate).

## 5. Small, reviewable changes
- One issue, one PR against `main`, with CI green before review.
- Prefer steering the existing agent on a PR over starting a new one.

## 6. Humans own the irreversible steps
- Bob merges. Agents never merge.
- Deleting repos, branches with unmerged work, issues, or files needs Bob's explicit yes.
- Going over the weekly usage pacing line needs Bob's OK each time.

## 7. Stay quiet while things are healthy
- Agents report to Engineering Lead only. Bob hears when something is blocked on him, a PR is ready to merge, or work is finished.
