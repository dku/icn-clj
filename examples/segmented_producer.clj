(ns segmented-producer
  "Example segmented producer for /spike/seg: a 720-byte object split into
  12 segments of 60 bytes, version named by startup time, FinalBlockId in
  MetaInfo. Serves discovery Interests (/spike/seg[/<version>]) with
  segment 0 and segment Interests by exact name."
  (:require [icn-clj.face.udp :as udp]
            [icn-clj.producer :as producer]
            [icn-clj.packet :as pkt]
            [icn-clj.name :as name]
            [icn-clj.security :as sec]
            [icn-clj.cert :as cert]
            [icn-clj.tlv :as tlv]))

(def seg-prefix ["spike" "seg"])
(def seg-size 60)
(def object-size 720)

(defn -main [& args]
  (let [port (if-let [p (first args)] (Integer/parseInt p) 17376)
        key-state (sec/load-key "seg-key.edn")
        kn (sec/key-name seg-prefix (:pub-bytes key-state))
        signer (sec/signer key-state kn)
        ;; self-signed certificate so trust-mode consumers can verify the
        ;; segments (fetched at <kn>/self/v1)
        cert-data (cert/self-signed-cert {:key-state key-state
                                          :key-name kn
                                          :version "v1"})
        cert-uri (name/uri (cert/self-cert-name kn "v1"))
        ;; the certificate is fetched with a CanBePrefix Interest for
        ;; <kn>/self; answer any name under that prefix with the cert
        cert-prefix (vec (butlast (cert/self-cert-name kn "v1")))
        version (str "v" (System/currentTimeMillis))
        content (byte-array (map unchecked-byte (range object-size)))
        segs (mapv #(byte-array %) (partition-all seg-size (vec content)))
        final (dec (count segs))
        handler (fn [{:keys [name]}]
                  (when (name/prefix-of? seg-prefix name)
                    (let [resp (if (name/prefix-of? cert-prefix name)
                                 cert-data
                                 (let [path (vec (drop (count seg-prefix) name))
                                       n (count path)
                                       seg-index (when (and (= n 2)
                                                            (re-matches #"[0-9]+" (name/component-at path 1)))
                                                   (Long/parseLong (name/component-at path 1)))]
                                   (cond
                                     ;; version pointer: /spike/seg/latest -> version string
                                     (and (= n 1) (= "latest" (name/component-at path 0)))
                                     (pkt/build-data {:name (name/append seg-prefix "latest")
                                                      :meta {:freshness 60000}
                                                      :content version
                                                      :signer signer})
                                     seg-index
                                     (pkt/build-data {:name (name/append seg-prefix version (str seg-index))
                                                      :meta {:final-block-id final :freshness 60000}
                                                      :content (segs seg-index)
                                                      :signer signer})
                                     :else nil)))]
                      (println (str ">I " (name/uri name)
                                    (when resp (str " -> " (count resp) "B"))))
                      (flush)
                      resp)))
        socket (udp/open port)]
    (println (str "Segmented producer on udp4://127.0.0.1:" port))
    (println (str "Object /spike/seg/" version ": " object-size " bytes in "
                  (count segs) " segments of " seg-size))
    (println (str "KeyName " (name/uri kn)))
    (println (str "Cert " cert-uri))
    (println (str "PublicKey " (tlv/bytes->hex (:pub-bytes key-state))))
    (flush)
    (producer/serve! socket handler)))
