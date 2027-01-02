# ADR-0006: How the gateway closes an HTTP/1.1 client connection

Status: Proposed. Date: 2026-12-29, revised 2027-01-02 after the second review. Task: IGW-006. Refines two connection rules of [ADR-0005](0005-ambiguous-framing.md) and corrects one sentence. Its other rules stay.

**Context.** The first review of the proxy found that two rules of ADR-0005 are right about safety but harm correct clients:

- "The gateway stops reading the body and closes the connection." Closing with unread data makes the kernel send a reset. A client that is still uploading then gets a send error, and may never read the answer.
- "HTTP/1.1 pipelining stays off." With the option off, any byte that arrives after a complete request, while the upstream works, gives 400. The upstream may have run the request already. A stray line break after a `POST` is enough.

**Decision.**

1. **Discard before closing, 2 seconds at most.** After an answer sent before the request body ended, the gateway closes its sending side, reads and discards the body, then drops the connection. All of it together takes at most 2 seconds, with TLS too. The bytes are never forwarded, stored or read as a request. There is no limit in bytes, because discarding needs no memory. IGW-006 does this for the gateway's own answers, IGW-015 for early answers of an upstream.

   After the discard, `request_filter` returns an error of type `ConnectionClosed` from the client side. Pingora then drops the connection, and `fail_to_proxy` sends nothing more. If it returned success, Pingora would shut the connection down a second time. Over TLS that waits for the client's closing message without a limit, so a silent client would hold the connection forever.
2. **Extra bytes do not disturb a running request.** The gateway turns Pingora's pipelining option on while a request runs and off in `logging`, before the connection could be used again. This guarantees:
   - Bytes after the end of a request never become part of it, and never reach the upstream as part of it.
   - If Pingora reads them while the request runs, it finishes the response and closes. They are not served.
   - After a request with `Transfer-Encoding`, nothing more is served on the connection.
   - Bytes that are read only after the response to a request with `Content-Length` or without a body are an ordinary next request. It passes every check like the first one. This also happens when the client sent them early and they were still waiting in a buffer, for example behind a large upload to a slow upstream.

   A client that pipelines must be ready to send the unanswered requests again, as RFC 9112 section 9.3.2 tells it to.

**Correction.** ADR-0005 says that `H1UpgradePolicy::Deny` turns an unrequested 101 into 502. That is true only if the client sent `Upgrade`. The gateway checks for 101 itself, see [proxy.md](../proxy.md).

**Tested** with Pingora 0.9.1, 12 to 25 runs per case, plaintext and TLS. Uploading 24 MiB to an unknown path, or to an upstream that closes, gave a send error in every run without rule 1 and in none with it. The client got the 404 or 502 each time. With rule 2, a line break, a second request and 200 KB of other data after a slow request all gave 200, and the second request never reached the upstream. For rule 1, a client that sent no body, a part of it, or all of it late, and then stayed silent: with the second shutdown the TLS connection was still open after 3 seconds, without it the connection was gone.

**Consequences.**

- A slow uploader holds its connection up to 2 seconds longer. The connection limit of IGW-016 must count it.
- The 2 seconds start when the answer has been written. A client that does not read earlier responses can delay that write without a limit until IGW-016.
- An upload that needs more than 2 seconds after the answer can still end in a reset. So can a client that sends more extra bytes than Pingora has read.
- **After extra bytes the gateway no longer notices that the client left** (SEC-031). It then does not cancel the upstream request. Pingora offers no way to keep watching the connection (read). Until IGW-016 such a request lasts as long as the upstream takes. From then on the upstream read timeout and the total time end it, and the connection limit counts it.
- If the body itself is malformed, the discard ends at that point, and the close can be a reset. We accept that: Pingora gives no access to the raw connection, and such a client is broken.
- The error after a discard is not a failure. The logger of IGW-008 must record the answer that was sent, not a lost client.
- If the `logging` step were lost, all pipelined requests would be served. They would still pass every check, but a test must guard it.
- Pingora's own 400 answers to a broken head do not get rule 1.

**Not chosen.** Leaving it as it is: clients would report random network errors instead of 404 or 502. Serving pipelined requests: few clients use it, and it makes any disagreement about where a body ends more dangerous.
