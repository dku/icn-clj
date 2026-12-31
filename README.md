# icn-clj

**Named Data Networking for Clojure, built for interactive development.**

icn-clj is an NDN implementation as a Clojure platform: the wire format
(NDN Packet Format Spec v0.3), names, packets, Ed25519 signatures,
certificates and trust policies, UDP/Unix/TCP faces, producers, consumers,
and segmented objects: as plain functions on plain data, so applications
are written, tested, and debugged the way Clojure applications are: at the
REPL.

```clojure
;; producer side (background thread, handler in an atom)
(def handler (atom nil))
(def server (future (producer/serve-with-handler! (udp/open 17378) handler)))

;; consumer side
(consumer/fetch! {:socket (udp/open 0) :host "127.0.0.1" :port 17378
                  :interest (pkt/encode-interest {:name (name/from-uri "/hello/World")})})
```

No forwarder required for the loopback case; plug into NDNd (or any
NDNLP-speaking forwarder) by pointing a face at it. Zero dependencies beyond
Clojure itself.

**Interactivity is the point.** A producer's serving loop runs in a
background thread and reads its handler from an atom on every request, so
`(reset! handler ...)` changes a live service without restarting it. Every
layer (TLV, names, packets, certificates) round-trips through the REPL.

![REPL session](docs/repl-session.png)

The session above (raw transcript in [docs/repl-session.txt](docs/repl-session.txt))
encodes an Interest, starts a signed producer in a background thread, fetches
`"Hello, REPL!"`, redefines the handler while it serves, and fetches
`"redefined live, no restart"`; see [docs/REPL.md](docs/REPL.md) for a
line-by-line tour.

## Features

- **Wire format** (`icn-clj.tlv`, `icn-clj.packet`): 253-style VarNumbers,
  TLV blocks, NNI values; Interest and Data encode/parse with
  MetaInfo (FreshnessPeriod, FinalBlockId, ValidityPeriod) and SignatureInfo
  (type + KeyLocator).
- **Security** (`icn-clj.security`, `icn-clj.cert`, `icn-clj.trust`): Ed25519
  keys and signers, self-signed and issuer-signed certificates
  (`<key>/<issuer-id>/<version>`), and a trust policy that walks a
  certificate chain to a pinned anchor, enforcing name shape, ContentType,
  ValidityPeriod, and every signature along the way.
- **Transports** (`icn-clj.face.udp`, `icn-clj.face.stream`): UDP, Unix
  stream, and TCP faces with NDNd-compatible framing (NDNLP, one LpPacket
  TLV per packet). Consumers and segmented fetches are transport-agnostic.
- **Segmented objects** (`icn-clj.segmented`): `/latest` version-pointer
  discovery on exact names (immune to content-store shadowing by
  certificates or stale versions), FinalBlockId from segment 0, parallel
  segment fetch, in-order reassembly.
- **Producers and consumers** (`icn-clj.producer`, `icn-clj.consumer`):
  serving loops (fixed or live-reloadable handlers), Interests with
  retransmission and verification.

## Quick start

```bash
git clone https://github.com/dku/icn-clj.git
cd icn-clj

clojure -M:test                 # 42 tests, 143 assertions
clojure -M:hello                # producer + consumer over UDP loopback
```

macOS: run with `-J-Djava.net.preferIPv4Stack=true` (the JVM otherwise binds
UDP sockets to IPv6 and misses IPv4 datagrams).

## Architecture

| Namespace | Purpose |
|---|---|
| `icn-clj.tlv` | VarNumber, TLV blocks, NNI, byte/hex helpers |
| `icn-clj.name` | Names: components, URIs, prefix matching |
| `icn-clj.packet` | Interest/Data encode and parse, MetaInfo, segmentation |
| `icn-clj.security` | Ed25519 keys, sign/verify, key names, signers |
| `icn-clj.cert` | Certificates: self-signed + issuer-signed, ValidityPeriod |
| `icn-clj.trust` | Chain validation to a pinned anchor |
| `icn-clj.lp` | NDNLPv2 LpPacket wrap/unwrap |
| `icn-clj.face.udp` | UDP face |
| `icn-clj.face.stream` | Unix + TCP stream faces |
| `icn-clj.producer` | `handle-interest`, `serve!`, `serve-with-handler!` |
| `icn-clj.consumer` | `fetch!` with retransmission and verification |
| `icn-clj.segmented` | `segmented-fetch!`: discovery + reassembly |
| `icn-clj.core` | Umbrella namespace |

## Segmented objects

`icn-clj.segmented/segmented-fetch!` fetches an object published as multiple
Data packets: an exact Interest for `<name>/latest` resolves the version
(the pointer Data's content is the version string), segment 0 yields the
FinalBlockId, and the remaining segments are retrieved on parallel
connections and reassembled in order. Exact-name discovery means the
forwarder's content store can never answer with unrelated descendants
(certificates under a `/KEY` component, stale versions).

```clojure
(seg/segmented-fetch! {:socket sock :host "127.0.0.1" :port 16363
                       :name (name/from-uri "/spike/seg") :parallel 4})
;; => {:prefix [..], :version "v1798737705354", :final-block-id 11,
;;     :segments 12, :content bytes}
```

Measured through the real forwarder: 720 bytes in 12 segments, 36.9 ms.

## Stream faces (Unix + TCP)

```clojure
(let [face (stream/open-unix "/path/to/ndnd.sock")]   ; or open-tcp "127.0.0.1" 16363
  (consumer/fetch! {:face face :interest (pkt/encode-interest {...})})
  (stream/close! face))
```

`fetch!` and `segmented-fetch!` take either `:socket :host :port` (UDP) or
`:face` / `:face + :face-maker` (stream). Server side: `serve-socket!`
(TCP) and `serve-channel!` (Unix).

## Certificate chains and trust policies

```clojure
(def verifier
  (trust/chain-verifier
   {:anchors #{"/site/KEY/24ec6e8e"}        ; pinned ROOT KEY names
    :fetch {:socket sock :host "127.0.0.1" :port 16363 :retx 1 :timeout-ms 500}
    :max-depth 4
    :last-error last-error}))               ; diagnostics atom

(consumer/fetch! {:socket sock :host "127.0.0.1" :port 16363
                  :interest interest :verifier verifier})
```

The verifier fetches the signer's certificate (from the Data's KeyLocator),
walks issuer KeyLocators up to a self-signed root, checks each certificate's
name shape, ContentType, ValidityPeriod, and signature (cert N signed with
cert N+1's key; the root self-signs), and requires the root's key name to be
anchored. Failures return false (like any rejected Data) and the reason
lands in `:last-error`.

## Demos

- `demos/hello.clj`: the smallest producer + consumer pair (`clojure -M:hello`).
- `examples/segmented-producer.clj` / `segmented-check.clj`: a 720-byte
  object in 12 segments fetched through a real forwarder.
- `examples/stream-check.clj`: fetch over Unix and TCP faces.
- `examples/chain-producer.clj` / `chain-check.clj`: a root→site→leaf
  certificate chain validated against a pinned anchor (verified end to end:
  app Data through the real forwarder, 3-certificate chain in ~88 ms).

## Run the tests

```bash
clojure -J-Djava.net.preferIPv4Stack=true -M:test
```

The IPv4 flag matters on macOS: the JVM otherwise binds UDP sockets to IPv6
and misses IPv4 datagrams.

## Interop notes

Validated against NDNd v1.5.3 and NDNts in a browser.

- Stream faces: one LpPacket TLV per packet, no extra length framing; bare
  (non-LP) packets are accepted inbound.
- NDNd v1.5.3 drops Data whose MetaInfo contains ValidityPeriod
 ("unrecognized critical TLV 253"): certificates must bypass it (fetch
  from the producer directly) until TLV 253 support lands.
- NDNd's management thread quits the whole forwarder when a WebSocket face
  closes; keep browser tabs open while testing over WS.

## Wire format lessons encoded here

- NDN TLV uses the 253-style VarNumber, not the 7-bit varint.
- Name is TLV type 7; NameComponent is type 8.
- NNI values are 1, 2, 4, or 8 octets; NDNts rejects 3-octet values.
- NDN's Data signed portion is Name + MetaInfo + Content + SignatureInfo.
- NDNd's UDP faces deliver NDNLPv2 LpPackets; replies may be bare Data.
- `CanBePrefix` Interests match any cached descendant, so certificates under
  an app prefix require the `/latest` discovery pattern.

## License

MIT; see [LICENSE](LICENSE).
