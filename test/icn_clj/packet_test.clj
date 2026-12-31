(ns icn-clj.packet-test
  (:require [clojure.test :refer [deftest is testing]]
            [icn-clj.packet :as pkt]
            [icn-clj.name :as name]
            [icn-clj.security :as sec]
            [icn-clj.tlv :as tlv]))

(def test-key (delay (sec/generate-key)))
(defn test-signer [key-locator]
  (sec/signer @test-key key-locator))

(deftest interest-round-trip
  (let [i (pkt/encode-interest {:name (name/from-uri "/spike/clj/v1")
                                :can-be-prefix? true
                                :must-be-fresh? true
                                :nonce (tlv/hex->bytes "01020304")
                                :lifetime 5000
                                :hop-limit 32
                                :params (tlv/utf8 "{\"x\":1}")})
        parsed (pkt/parse-interest i)]
    (is (some? parsed))
    (is (= "/spike/clj/v1" (name/uri (:name parsed))))
    (is (:can-be-prefix? parsed))
    (is (:must-be-fresh? parsed))
    (is (= [1 2 3 4] (seq (:nonce parsed))))
    (is (= 5000 (:lifetime parsed)))
    (is (= 32 (:hop-limit parsed)))
    (is (= "{\"x\":1}" (tlv/utf8-str (:params parsed))))
    (testing "ApplicationParameters use TLV 0x24 (36), per the v0.3 spec"
      (let [interest-value (:value (tlv/read-tlv i 0))
            app-param-tlvs (filter #(= (:type %) 36) (tlv/walk interest-value))
            app-param-tlvs-32 (filter #(= (:type %) 32) (tlv/walk interest-value))]
        (is (= 1 (count app-param-tlvs)))
        (is (zero? (count app-param-tlvs-32)))))))

(deftest signed-interest-round-trip
  (let [kn ["spike" "clj" "KEY" "test"]
        i (pkt/encode-interest
           {:name (name/from-uri "/spike/clj/notify")
            :params (tlv/utf8 "/spike/clj/v2")
            :lifetime 2000
            :signer (sec/interest-signer @test-key kn)})
        parsed (pkt/parse-interest i)]
    (is (some? parsed))
    (is (= "/spike/clj/notify" (name/uri (:name parsed))))
    (is (= "/spike/clj/v2" (tlv/utf8-str (:params parsed))))
    (is (= 5 (:sig-type (:sig-info parsed))))
    (is (= 64 (alength (:sig-value parsed))))
    (is (sec/ed25519-verify (:pub-bytes @test-key)
                            (:signed-portion parsed)
                            (:sig-value parsed)))
    (testing "the signed portion covers Name..SignatureInfo (0x2C), not the value (0x2E)"
      (let [interest-value (:value (tlv/read-tlv i 0))
            sig-info-tlvs (filter #(= (:type %) 44) (tlv/walk interest-value))
            sig-value-tlvs (filter #(= (:type %) 46) (tlv/walk interest-value))]
        (is (= 1 (count sig-info-tlvs)))
        (is (= 1 (count sig-value-tlvs)))))))

(deftest data-build-parse-and-verify
  (let [kn ["spike" "clj" "KEY" "test"]
        data (pkt/build-data
              {:name (name/from-uri "/spike/clj/v1")
               :meta {:freshness 60000}
               :content "hello icn-clj"
               :signer (test-signer kn)})
        parsed (pkt/parse-data data)]
    (is (= "/spike/clj/v1" (name/uri (:name parsed))))
    (is (= 60000 (:freshness (:meta parsed))))
    (is (= "hello icn-clj" (tlv/utf8-str (:content parsed))))
    (is (= 64 (alength (:sig-value parsed))))
    (is (sec/ed25519-verify (:pub-bytes @test-key)
                            (:signed-portion parsed)
                            (:sig-value parsed)))
    (testing "tampered content fails verification"
      (let [needle (.getBytes "hello" "UTF-8")
            bad (byte-array data)
            idx (loop [i 0]
                  (cond
                    (>= (+ i (alength needle)) (alength bad)) -1
                    (every? #(= (aget needle %) (aget bad (+ i %)))
                            (range (alength needle))) i
                    :else (recur (inc i))))]
        (is (pos? idx))
        (aset bad idx (unchecked-byte (bit-xor (aget bad idx) 1)))
        (let [tampered (pkt/parse-data bad)]
          (is (not (sec/ed25519-verify (:pub-bytes @test-key)
                                       (:signed-portion tampered)
                                       (:sig-value tampered)))))))))

(deftest segmentation
  (let [content (byte-array 250 (map unchecked-byte (repeat 0x61))) ; 250 x 'a'
        kn ["spike" "clj" "KEY" "seg"]
        pkts (pkt/segmented-data (name/from-uri "/spike/clj/big")
                                 content (test-signer kn)
                                 {:chunk-size 100 :freshness 60000})]
    (is (= 3 (count pkts)))
    (let [parsed (mapv pkt/parse-data pkts)]
      (is (= [0 1 2] (mapv #(aget ^bytes (last (:name %)) 0) parsed))
          "segment components 0, 1, 2")
      (is (every? #(= 2 (:final-block-id (:meta %))) parsed)
          "final-block-id in meta points at segment 2")
      (is (java.util.Arrays/equals ^bytes content
                                  ^bytes (apply tlv/cat-bytes (mapv :content parsed)))
          "reassembled content matches")
      (is (every? #(sec/ed25519-verify (:pub-bytes @test-key)
                                       (:signed-portion %)
                                       (:sig-value %))
                  parsed)
          "every segment verifies"))))

(deftest parse-interest-rejects-data
  (let [data (pkt/build-data {:name (name/from-uri "/x")
                              :meta {}
                              :content "x"
                              :signer (test-signer ["x"])})]
    (is (nil? (pkt/parse-interest data)))))
