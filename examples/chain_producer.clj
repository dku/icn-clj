(ns chain-producer
  "Example certificate-chain producer: root -> site -> leaf certificates plus
  application Data signed by the leaf key with KeyLocator = leaf cert name.
  Prints the trust anchor (root KEY name) for the chain-check consumer."
  (:require [icn-clj.face.udp :as udp]
            [icn-clj.producer :as producer]
            [icn-clj.cert :as cert]
            [icn-clj.packet :as pkt]
            [icn-clj.name :as name]
            [icn-clj.security :as sec])
  (:import [java.time Duration Instant ZoneOffset]
           [java.time.format DateTimeFormatter]))

(def iso-fmt (DateTimeFormatter/ofPattern "uuuuMMdd'T'HHmmss"))

(defn iso-delta [days]
  (-> (Instant/now)
      (.plus (Duration/ofDays days))
      (.atZone ZoneOffset/UTC)
      (.format iso-fmt)))

(defn -main [& args]
  (let [port (if-let [p (first args)] (Integer/parseInt p) 17377)
        validity {:not-before (iso-delta -1) :not-after (iso-delta 30)}
        root-ks (sec/generate-key)
        root-kn (sec/key-name ["site"] (:pub-bytes root-ks))
        root-cert (cert/self-signed-cert {:key-state root-ks :key-name root-kn
                                          :version "v1" :validity validity})
        root-cn (cert/self-cert-name root-kn "v1")
        site-ks (sec/generate-key)
        site-kn (sec/key-name ["site" "site"] (:pub-bytes site-ks))
        site-cert (cert/issue-cert {:subject-state site-ks
                                    :subject-key-name site-kn
                                    :issuer-state root-ks
                                    :issuer-cert-name root-cn
                                    :issuer-id "NA" :version "v1"
                                    :validity validity})
        site-cn (cert/cert-name site-kn "NA" "v1")
        leaf-ks (sec/generate-key)
        leaf-kn (sec/key-name ["site" "app"] (:pub-bytes leaf-ks))
        leaf-cert (cert/issue-cert {:subject-state leaf-ks
                                    :subject-key-name leaf-kn
                                    :issuer-state site-ks
                                    :issuer-cert-name site-cn
                                    :issuer-id "NA" :version "v1"
                                    :validity validity})
        leaf-cn (cert/cert-name leaf-kn "NA" "v1")
        app-data (pkt/build-data {:name (name/from-uri "/site/app/data/1")
                                  :meta {:freshness 60000}
                                  :content "hello over a certificate chain"
                                  :signer (sec/signer leaf-ks leaf-cn)})
        by-uri {(name/uri root-cn) root-cert
                (name/uri site-cn) site-cert
                (name/uri leaf-cn) leaf-cert
                "/site/app/data/1" app-data}
        handler (fn [{:keys [name]}]
                  (let [resp (get by-uri (name/uri name))]
                    (println (str ">I " (name/uri name)
                                  (when resp (str " -> " (count resp) "B"))))
                    (flush)
                    resp))
        socket (udp/open port)]
    (println (str "Chain producer on udp4://127.0.0.1:" port))
    (println (str "Trust anchor (root KEY name): " (name/uri root-kn)))
    (println (str "  root " (name/uri root-cn)))
    (println (str "  site " (name/uri site-cn)))
    (println (str "  leaf " (name/uri leaf-cn)))
    (println "  app  /site/app/data/1")
    (flush)
    ;; the anchor for chain-check; test harnesses read this file
    (when-let [f (System/getenv "ICN_ANCHOR_FILE")]
      (spit f (name/uri root-kn)))
    (producer/serve! socket handler)))
