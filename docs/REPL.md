# icn-clj: the REPL

icn-clj is built to be driven interactively. Every wire operation is a plain
function on plain data (byte arrays, component vectors, maps), so you can
build, sign, parse, and verify packets at the REPL, and producers run their
serving loops in a background thread with the handler in an atom, so
redefining behavior is one `reset!` away. No restart, no recompile, no
forwarder required for the loopback case.

Start a REPL:

```bash
clojure -J-Djava.net.preferIPv4Stack=true
```

(The JVM flag matters on macOS: otherwise UDP sockets bind to IPv6 and miss
IPv4 datagrams.)

## 1. Craft a packet and inspect it

```clojure
(require '[icn-clj.packet :as pkt]
         '[icn-clj.name :as name]
         '[icn-clj.security :as sec]
         '[icn-clj.tlv :as tlv])

;; An Interest is data in, data out:
(def interest
  (pkt/encode-interest {:name (name/from-uri "/hello/REPL")
                        :can-be-prefix? true}))

(tlv/bytes->hex interest)         ; => "050f0708..."
(pkt/parse-interest interest)     ; => {:name [...], :can-be-prefix? true, ...}
```

## 2. Start a producer in the background

```clojure
(require '[icn-clj.face.udp :as udp]
         '[icn-clj.producer :as producer])

(def key-state (sec/generate-key))
(def handler (atom nil))          ; the live, redefinable handler

(def psock (udp/open 17378))
(def server (future (producer/serve-with-handler! psock handler)))

(reset! handler
        (fn [{:keys [name]}]
          (when (name/prefix-of? (name/from-uri "/hello") name)
            (let [kn (sec/key-name ["hello"] (:pub-bytes key-state))]
              (pkt/build-data {:name name
                               :meta {:freshness 60000}
                               :content (str "Hello, " (name/component-at name 1) "!")
                               :signer (sec/signer key-state kn)})))))
```

The loop reads `@handler` on every request.

## 3. Fetch it

```clojure
(require '[icn-clj.consumer :as consumer])

(def csock (udp/open 0))
(def {:keys [parsed]}
  (consumer/fetch! {:socket csock
                    :host "127.0.0.1" :port 17378
                    :interest (pkt/encode-interest {:name (name/from-uri "/hello/REPL")})
                    :retx 1 :timeout-ms 500}))

(tlv/utf8-str (:content parsed))  ; => "Hello, REPL!"
```

## 4. Change the producer while it is running

```clojure
(reset! handler
        (fn [{:keys [name]}]
          (when (name/prefix-of? (name/from-uri "/hello") name)
            (let [kn (sec/key-name ["hello"] (:pub-bytes key-state))]
              (pkt/build-data {:name name
                               :meta {:freshness 60000}
                               :content "new behavior, no restart"
                               :signer (sec/signer key-state kn)})))))

;; the very next fetch already sees the new handler
```

The same pattern works for every transport: `serve-with-handler!` (UDP) and
`serve-connection-with-handler!` (Unix/TCP, in `icn-clj.face.stream`).

## 5. Verify signatures and trust chains interactively

```clojure
(require '[icn-clj.trust :as trust])

(def last-error (atom nil))
(def verifier
  (trust/chain-verifier
   {:anchors #{"/hello/KEY/<kid>"}            ; pin a root key name
    :fetch {:socket csock :host "127.0.0.1" :port 17378 :retx 1 :timeout-ms 500}
    :last-error last-error}))

(verifier parsed)                 ; => true / false, reason in @last-error
```

## 6. Debug wire traffic in the REPL

```clojure
(require '[icn-clj.lp :as lp])

;; what NDNd actually puts on the wire:
(def wire (lp/wrap (pkt/encode-interest {:name (name/from-uri "/x")})))
(tlv/bytes->hex wire)

;; and back:
(pkt/parse-interest (lp/unwrap wire))
```

For a complete walk-through of a bigger application (certificate chain,
segmented objects, stream faces), see the demo apps under `examples/` and
`demos/`.
