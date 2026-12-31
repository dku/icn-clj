(ns hello
  "The smallest possible icn-clj application: a producer that answers
  /hello/<your-name> and a consumer that fetches it, all over a local UDP
  loopback - no forwarder required.

  Run:  clojure -J-Djava.net.preferIPv4Stack=true -M:hello

  The same flow works line by line in the REPL (see docs/REPL.md); the
  serving loop runs in a background future and the handler lives in an
  atom, so you can redefine the handler while the producer keeps serving."
  (:require [icn-clj.face.udp :as udp]
            [icn-clj.producer :as producer]
            [icn-clj.consumer :as consumer]
            [icn-clj.packet :as pkt]
            [icn-clj.name :as name]
            [icn-clj.security :as sec]
            [icn-clj.tlv :as tlv]))

(def key-state (sec/generate-key))

(defn greeting-handler [{:keys [name]}]
  (when (name/prefix-of? (name/from-uri "/hello") name)
    (let [who (name/component-at name 1)
          kn (sec/key-name ["hello"] (:pub-bytes key-state))]
      (pkt/build-data
       {:name name
        :meta {:freshness 60000}
        :content (str "Hello, " who "! Signed over NDN.")
        :signer (sec/signer key-state kn)}))))

(defn -main [& args]
  (let [port (if-let [p (first args)] (Integer/parseInt p) 17378)
        handler (atom greeting-handler)   ; reset! me from the REPL
        psock (udp/open port)
        server (future (producer/serve-with-handler! psock handler))
        csock (udp/open 0)]
    (println (str "Producer serving /hello on udp4://127.0.0.1:" port))
    (let [interest (pkt/encode-interest {:name (name/from-uri "/hello/World")})
          {:keys [parsed]} (consumer/fetch! {:socket csock
                                             :host "127.0.0.1"
                                             :port port
                                             :interest interest
                                             :retx 1
                                             :timeout-ms 500})]
      (println (str "Fetched: " (tlv/utf8-str (:content parsed)))))
    (println "Serving until killed; connect a REPL to redefine `handler`.")
    (deref server)))
