(ns icn-clj.packet
  "NDN Interest and Data packets (NDN Packet Format Specification v0.3)."
  (:require [icn-clj.tlv :as tlv]
            [icn-clj.name :as name]))

;; TLV-TYPE numbers
(def INTEREST-TYPE 5)
(def DATA-TYPE 6)
(def META-INFO 20)
(def CONTENT 21)
(def SIG-INFO 22)
(def SIG-VALUE 23)
(def CONTENT-TYPE 24)
(def FRESHNESS 25)
(def FINAL-BLOCK 26)
(def SIG-TYPE 27)
(def KEY-LOCATOR 28)
;; ValidityPeriod (in MetaInfo, used by certificates)
(def VALIDITY-PERIOD 253)
(def NOT-BEFORE 254)
(def NOT-AFTER 255)

;; Interest fields
(def CAN-BE-PREFIX 33)
(def MUST-BE-FRESH 18)
(def NONCE 10)
(def INTEREST-LIFETIME 12)
(def HOP-LIMIT 34)
(def APP-PARAMS 36)  ; ApplicationParameters, TLV 0x24 (NDN Packet Format v0.3)
(def INTEREST-SIG-INFO 44)   ; InterestSignatureInfo, TLV 0x2C (signed Interests)
(def INTEREST-SIG-VALUE 46)  ; InterestSignatureValue, TLV 0x2E

(def DEFAULT-LIFETIME 4000)

(declare parse-sig-info)  ; defined in the Data section below

;; ---------------------------------------------------------------------------
;; Interest
;; ---------------------------------------------------------------------------

(defn random-nonce
  "4 random octets."
  ^bytes []
  (byte-array (repeatedly 4 #(unchecked-byte (rand-int 256)))))

(defn encode-interest
  "Encode an Interest. Options:
    :name            component vector (required)
    :can-be-prefix?  boolean
    :must-be-fresh?  boolean
    :nonce           4-byte array (default: random)
    :lifetime        milliseconds (default 4000)
    :hop-limit       integer (optional)
    :params          ApplicationParameters bytes (optional)
    :signer          (fn [base-signed-bytes] {:sig-info bytes :sig-value bytes})
                     signs the Interest per the v0.3 spec: the signed portion
                     is Name..ApplicationParameters, and the signer's
                     SignatureInfo/SignatureValue must be TLV 0x2C/0x2E (see
                     security/interest-signer)."
  ^bytes [{:keys [name can-be-prefix? must-be-fresh? nonce lifetime hop-limit
                  params signer]
    :or {nonce (random-nonce) lifetime DEFAULT-LIFETIME}}]
  (let [base (apply tlv/cat-bytes
                    (concat
                     [(name/encode name)
                      (when can-be-prefix? (tlv/tlv CAN-BE-PREFIX (byte-array 0)))
                      (when must-be-fresh? (tlv/tlv MUST-BE-FRESH (byte-array 0)))
                      (tlv/tlv NONCE nonce)
                      (tlv/tlv INTEREST-LIFETIME (tlv/nni lifetime))
                      (when hop-limit (tlv/tlv HOP-LIMIT (tlv/nni hop-limit)))
                      (when params (tlv/tlv APP-PARAMS params))]))
        {:keys [sig-info sig-value]} (when signer (signer base))]
    (tlv/tlv INTEREST-TYPE (tlv/cat-bytes base sig-info sig-value))))

(defn parse-interest
  "Parse an Interest packet. Returns a map (:name, :can-be-prefix?,
  :must-be-fresh?, :nonce, :lifetime, :hop-limit, :params, and for signed
  Interests :sig-info, :sig-value, :signed-portion) or nil when the packet
  is not an Interest."
  [^bytes packet]
  (try
    (let [{:keys [type value next]} (tlv/read-tlv packet 0)]
      (when (= type INTEREST-TYPE)
        (let [header (- next (alength value))
              fields (reduce
                      (fn [acc {:keys [type value]}]
                        (case type
                          7 (assoc acc :name (name/parse-typed value))
                          33 (assoc acc :can-be-prefix? true)
                          18 (assoc acc :must-be-fresh? true)
                          10 (assoc acc :nonce value)
                          12 (assoc acc :lifetime (tlv/nni->long value))
                          34 (assoc acc :hop-limit (tlv/nni->long value))
                          36 (assoc acc :params value)
                          44 (assoc acc :sig-info (parse-sig-info value))
                          46 (assoc acc :sig-value value)
                          acc))
                      {}
                      (tlv/walk value))
              sig-value-off (some (fn [[t off _]] (when (= t INTEREST-SIG-VALUE) off))
                                  (loop [off header acc []]
                                    (if (>= off (+ header (alength value)))
                                      acc
                                      (let [{ft :type nxt :next} (tlv/read-tlv packet off)]
                                        (recur nxt (conj acc [ft off nxt]))))))]
          (cond-> fields
            sig-value-off (assoc :signed-portion
                                 (java.util.Arrays/copyOfRange packet header
                                                              sig-value-off))))))
    (catch Exception _
      nil)))

;; ---------------------------------------------------------------------------
;; Data
;; ---------------------------------------------------------------------------

(defn encode-validity
  "Encode MetaInfo ValidityPeriod from {:not-before iso-string,
  :not-after iso-string} (ISO 8601 compact, e.g. 20261231T120000)."
  ^bytes [{:keys [not-before not-after]}]
  (tlv/tlv VALIDITY-PERIOD
           (apply tlv/cat-bytes
                  (filter some?
                          [(when not-before (tlv/tlv NOT-BEFORE not-before))
                           (when not-after (tlv/tlv NOT-AFTER not-after))]))))

(defn parse-validity
  "Parse a ValidityPeriod TLV value into {:not-before string, :not-after string}."
  [^bytes value]
  (reduce (fn [m {:keys [type value]}]
            (case type
              254 (assoc m :not-before (tlv/utf8-str value))
              255 (assoc m :not-after (tlv/utf8-str value))
              m))
          {}
          (tlv/walk value)))

(defn- parse-meta
  "Parse a MetaInfo TLV value. FinalBlockId is NNI-encoded in its TLV-LENGTH
  with an empty TLV-VALUE (Spec v0.3), so a generic TLV walk would misparse
  the following fields; handle it explicitly."
  [^bytes value]
  (loop [off 0
         m {}]
    (if (>= off (alength value))
      m
      (let [[type o1] (tlv/read-varint value off)
            [len o2] (tlv/read-varint value o1)
            end (+ o2 len)
            slice #(java.util.Arrays/copyOfRange value o2 end)]
        (cond
          ;; FinalBlockId's value is a NameComponent TLV wrapping the NNI
          (= type FINAL-BLOCK)
          (recur end (assoc m :final-block-id
                            (let [{:keys [value]} (tlv/read-tlv (slice) 0)]
                              (tlv/nni->long value))))
          (= type CONTENT-TYPE) (recur end (assoc m :content-type (tlv/nni->long (slice))))
          (= type FRESHNESS) (recur end (assoc m :freshness (tlv/nni->long (slice))))
          (= type VALIDITY-PERIOD) (recur end (assoc m :validity (parse-validity (slice))))
          :else (recur end m))))))

(defn- parse-sig-info
  "Parse a SignatureInfo TLV value into {:sig-type long, :key-locator
  components (when present)}. KeyLocator.Name is the full Name TLV."
  [^bytes value]
  (reduce (fn [m {:keys [type value]}]
            (case type
              27 (assoc m :sig-type (tlv/nni->long value))
              28 (assoc m :key-locator
                        (let [{:keys [value]} (tlv/read-tlv value 0)]
                          (name/parse-typed value)))
              m))
          {}
          (tlv/walk value)))

(defn- encode-meta-info
  [{:keys [content-type freshness final-block-id validity]}]
  (tlv/tlv META-INFO
           (apply tlv/cat-bytes
                  (filter some?
                          [(when content-type (tlv/tlv CONTENT-TYPE (tlv/nni content-type)))
                           (when freshness (tlv/tlv FRESHNESS (tlv/nni freshness)))
                           ;; FinalBlockId: TLV-VALUE is a NameComponent
                           ;; (TLV 8) carrying the NNI (Spec v0.3); NDNd v1.5.3
                           ;; only accepts the non-spec raw-NNI value form
                           (when final-block-id
                             (tlv/tlv FINAL-BLOCK
                                      (tlv/tlv 8 (tlv/nni final-block-id))))
                           (when validity (encode-validity validity))]))))

(defn build-data
  "Build a Data packet.
    :name     component vector
    :meta     {:content-type :freshness :final-block-id} (all optional)
    :content  byte array or string
    :signer   (fn [base-signed-bytes] {:sig-info bytes :sig-value bytes})
              The signer receives the TLV bytes from Name through Content and
              must return the SignatureInfo and SignatureValue TLV bytes; it
              decides what belongs in the signed portion. NDN's signed portion
              is Name + MetaInfo + Content + SignatureInfo."
  ^bytes [{:keys [name meta content signer]}]
  (let [content-b (if (bytes? content) content (tlv/utf8 content))
        base (tlv/cat-bytes (name/encode name)
                            (encode-meta-info meta)
                            (tlv/tlv CONTENT content-b))
        {:keys [sig-info sig-value]} (signer base)]
    (tlv/tlv DATA-TYPE (tlv/cat-bytes base sig-info sig-value))))

(defn parse-data
  "Parse a Data packet. Returns a map with :name (components), :meta,
  :content, :signed-portion, :sig-info, and :sig-value."
  [^bytes packet]
  (let [{:keys [type value next]} (tlv/read-tlv packet 0)]
    (when (= type DATA-TYPE)
      (let [header (- next (alength value)) ;; offset where the Data value begins
            fields (reduce
                    (fn [acc {:keys [type value]}]
                      (case type
                        7 (assoc acc :name (name/parse-typed value))
                        20 (assoc acc :meta (parse-meta value))
                        21 (assoc acc :content value)
                        22 (assoc acc :sig-info (parse-sig-info value))
                        23 (assoc acc :sig-value value)
                        acc))
                    {}
                    (tlv/walk value))
            sig-value-off (some (fn [[t off _]] (when (= t SIG-VALUE) off))
                                (loop [off header acc []]
                                  (if (>= off (+ header (alength value)))
                                    acc
                                    (let [{ft :type nxt :next} (tlv/read-tlv packet off)]
                                      (recur nxt (conj acc [ft off nxt]))))))]
        (assoc fields
               :signed-portion (java.util.Arrays/copyOfRange packet header sig-value-off))))))

;; ---------------------------------------------------------------------------
;; Segmentation
;; ---------------------------------------------------------------------------

(defn segment-component
  "The i-th segment component (single octet)."
  ^bytes [i]
  (let [b (byte-array 1)]
    (aset b 0 (unchecked-byte i))
    b))

(defn segmented-data
  "Split content into chunks of chunk-size bytes and build one Data packet per
  segment. Each packet carries :final-block-id in MetaInfo, and the name is
  base-name with an i-th segment component appended. Returns a vector of
  encoded Data packets."
  [base-name content signer {:keys [chunk-size freshness]
                             :or {chunk-size 8000 freshness 60000}}]
  (let [^bytes content-b (if (bytes? content) content (tlv/utf8 content))
        chunks (mapv #(java.util.Arrays/copyOfRange
                       content-b %
                       (min (+ % chunk-size) (alength content-b)))
                     (range 0 (alength content-b) chunk-size))
        final (dec (count chunks))]
    (mapv (fn [i ^bytes chunk]
            (build-data
             {:name (name/append base-name (segment-component i))
              :meta {:freshness freshness :final-block-id final}
              :content chunk
              :signer signer}))
          (range (count chunks))
          chunks)))
