# ADR-0006: How the gateway closes an HTTP/1.1 client connection

Status: Proposed. Date: 2026-12-29. Task: IGW-006. Refines two connection rules of [ADR-0005](0005-ambiguous-framing.md) and corrects one sentence. Its other rules stay.

**Context.** The first review of the proxy found that two rules of ADR-0005 are right about safety but harm correct clients:

- "The gateway stops reading the body and closes the connection." Closing with unread data makes the kernel send a reset. A client that is still uploading then gets a send error, and may never read the answer.
- "HTTP/1.1 pipelining stays off." With the option off, any byte that arrives after a complete request, while the upstream works, gives 400. The upstream may have run the request already. A stray line break after a `POST` is enough.

**Decision.**

1. **Discard before closing.** After an answer sent before the request body ended, the gateway closes its sending side, then reads and discards the body for at most 2 seconds in total, then closes. The bytes are never forwarded, stored or read as a request. There is no limit in bytes, because discarding needs no memory. IGW-006 does this for the gateway's own answers, IGW-015 for early answers of an upstream.
2. **Extra bytes do not end a running request, and are never served.** The gateway turns Pingora's pipelining option on while a request runs and off in `logging`, before the connection could be used again. Pingora then keeps the extra bytes, finishes the response and closes. A client that pipelines gets the first answer and must send the rest again, which RFC 9112 section 9.3.2 tells it to expect.

**Correction.** ADR-0005 says that `H1UpgradePolicy::Deny` turns an unrequested 101 into 502. That is true only if the client sent `Upgrade`. The gateway checks for 101 itself, see [proxy.md](../proxy.md).

**Tested** with Pingora 0.9.1, 12 to 25 runs per case, plaintext and TLS. Uploading 24 MiB to an unknown path, or to an upstream that closes, gave a send error in every run without rule 1 and in none with it. The client got the 404 or 502 each time. With rule 2, a line break, a second request and 200 KB of other data after a slow request all gave 200, and the second request never reached the upstream.

**Consequences.**

- A slow uploader holds its connection up to 2 seconds longer. The connection limit of IGW-016 must count it.
- An upload that needs more than 2 seconds after the answer can still end in a reset. So can a client that sends more extra bytes than Pingora has read.
- If the `logging` step were lost, pipelined requests would be served. They would still pass every check, but a test must guard it.
- Pingora's own 400 answers to a broken head do not get rule 1.

**Not chosen.** Leaving it as it is: clients would report random network errors instead of 404 or 502. Serving pipelined requests: few clients use it, and it makes any disagreement about where a body ends more dangerous.
