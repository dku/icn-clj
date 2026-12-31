(ns icn-clj.producer-consumer-test
  (:require [clojure.test :refer [deftest is testing]]
            [icn-clj.face.udp :as udp]
            [icn-clj.producer :as producer]
            [icn-clj.consumer :as consumer]
            [icn-clj.lp :as lp]
            [icn-clj.packet :as pkt]
            [icn-clj.name :as name]
            [icn-clj.security :as sec]
            [icn-clj.tlv :as tlv])
  (:import [java.net DatagramSocket]))

(def test-key (delay (sec/generate-key)))

(defn- app-handler
  "Handler that answers any Interest under /spike/clj with signed Data whose
  name is the Interest name."
  [{:keys [name]}]
  (when (name/prefix-of? (name/from-uri "/spike/clj") name)
    (let [kn (sec/key-name ["spike" "clj"] (:pub-bytes @test-key))]
      (pkt/build-data
       {:name name
        :meta {:freshness 60000}
        :content "hello from icn-clj"
        :signer (sec/signer @test-key kn)}))))

(defn- serve-one!
  "Serve exactly one Interest on psock in a future."
  [psock handler]
  (future
    (let [{:keys [payload host port]} (udp/receive! psock)]
      (when-let [data (producer/handle-interest handler payload)]
        (udp/send! psock data host port)))))

(deftest end-to-end-udp
  (let [psock (udp/open 0)
        pport (udp/port psock)
        csock (udp/open 0)
        server (serve-one! psock app-handler)
        interest (pkt/encode-interest {:name (name/from-uri "/spike/clj/v1")
                                       :lifetime 1000})
        verifier (fn [parsed]
                   (sec/ed25519-verify (:pub-bytes @test-key)
                                       (:signed-portion parsed)
                                       (:sig-value parsed)))]
    (try
      (let [{:keys [parsed]} (consumer/fetch! {:socket csock
                                               :interest interest
                                               :host "127.0.0.1"
                                               :port pport
                                               :retx 1
                                               :timeout-ms 500
                                               :verifier verifier})]
        (is (= "/spike/clj/v1" (name/uri (:name parsed))))
        (is (= "hello from icn-clj" (tlv/utf8-str (:content parsed)))))
      (finally
        (deref server 2000 nil)
        (udp/close! psock)
        (udp/close! csock)))))

(deftest timeout-on-unknown-prefix
  (let [psock (udp/open 0)
        pport (udp/port psock)
        csock (udp/open 0)
        server (serve-one! psock app-handler) ; will return nil -> no reply
        interest (pkt/encode-interest {:name (name/from-uri "/other/x")})]
    (try
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"timed out"
                            (consumer/fetch! {:socket csock
                                              :interest interest
                                              :host "127.0.0.1"
                                              :port pport
                                              :retx 1
                                              :timeout-ms 300})))
      (finally
        (deref server 2000 nil)
        (udp/close! psock)
        (udp/close! csock)))))

(deftest accepts-lp-wrapped-data
  ;; NDNd wraps Data in LpPackets on UDP faces; the consumer must unwrap.
  (let [psock (udp/open 0)
        pport (udp/port psock)
        csock (udp/open 0)
        server (future
                 (let [{:keys [payload host port]} (udp/receive! psock)]
                   (when-let [data (producer/handle-interest app-handler payload)]
                     (udp/send! psock (lp/wrap data) host port))))
        interest (pkt/encode-interest {:name (name/from-uri "/spike/clj/lp")})]
    (try
      (let [{:keys [parsed]} (consumer/fetch! {:socket csock
                                              :interest interest
                                              :host "127.0.0.1"
                                              :port pport
                                              :retx 0
                                              :timeout-ms 500})]
        (is (= "hello from icn-clj" (tlv/utf8-str (:content parsed)))))
      (finally
        (deref server 2000 nil)
        (udp/close! psock)
        (udp/close! csock)))))

(deftest live-handler-reload
  ;; serve-with-handler! reads the handler atom on every request: redefine
  ;; the handler between fetches and observe the new behavior, no restart.
  (let [psock (udp/open 0)
        pport (udp/port psock)
        csock (udp/open 0)
        handler-atom (atom app-handler)
        server (future (producer/serve-with-handler! psock handler-atom))
        fetch (fn [n]
                (let [{:keys [parsed]}
                      (consumer/fetch! {:socket csock
                                        :interest (pkt/encode-interest
                                                   {:name (name/from-uri (str "/spike/clj/v" n))})
                                        :host "127.0.0.1"
                                        :port pport
                                        :retx 0
                                        :timeout-ms 500})]
                  (tlv/utf8-str (:content parsed))))]
    (try
      (is (= "hello from icn-clj" (fetch 1)))
      (reset! handler-atom
              (fn [{:keys [name]}]
                (when (name/prefix-of? (name/from-uri "/spike/clj") name)
                  (let [kn (sec/key-name ["spike" "clj"] (:pub-bytes @test-key))]
                    (pkt/build-data
                     {:name name
                      :meta {:freshness 60000}
                      :content "reloaded from the REPL"
                      :signer (sec/signer @test-key kn)})))))
      (is (= "reloaded from the REPL" (fetch 2)))
      (finally
        (udp/close! psock) ; unblock the serve loop
        (try (deref server 2000 nil)
             (catch java.util.concurrent.ExecutionException _ nil)
             (catch java.net.SocketException _ nil))
        (udp/close! csock)))))

(deftest rejects-tampered-data
  (let [psock (udp/open 0)
        pport (udp/port psock)
        csock (udp/open 0)
        server (serve-one! psock app-handler)
        interest (pkt/encode-interest {:name (name/from-uri "/spike/clj/tamper")})]
    (try
      (let [{:keys [data]} (consumer/fetch! {:socket csock
                                             :interest interest
                                             :host "127.0.0.1"
                                             :port pport
                                             :retx 0
                                             :timeout-ms 500})
            bad (byte-array data)
            needle (.getBytes "hello" "UTF-8")
            idx (loop [i 0]
                  (cond
                    (>= (+ i (alength needle)) (alength bad)) -1
                    (every? #(= (aget needle %) (aget bad (+ i %)))
                            (range (alength needle))) i
                    :else (recur (inc i))))]
        (aset bad idx (unchecked-byte (bit-xor (aget bad idx) 1)))
        (let [parsed (pkt/parse-data bad)]
          (is (not (sec/ed25519-verify (:pub-bytes @test-key)
                                       (:signed-portion parsed)
                                       (:sig-value parsed))))))
      (finally
        (deref server 2000 nil)
        (udp/close! psock)
        (udp/close! csock)))))
