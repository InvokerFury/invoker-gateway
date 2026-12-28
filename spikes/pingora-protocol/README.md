# Pingora protocol spike

Throwaway code that checks what Pingora 0.9.1 does by default. Not product code. Results of the run on 2026-12-28 are in `result.txt`; conclusions are in `docs/architecture/phase-0-assessment.md`.

    openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost
    cargo build
    ./target/debug/pingora-spike & sleep 1; node probe.mjs; kill %1

Needs Node 22 and ports 8080, 8443, 9101 to 9103. "gRPC-style" means bidirectional HTTP/2 streaming with trailers, not a real gRPC client.
