(ns icn-clj.segmented
  "Segmented object fetch: resolve the version via a /latest version pointer
  (exact Interest, so the forwarder's content store can never answer with
  unrelated descendants like certificates), then fetch all segments
  (FinalBlockId from segment 0) and reassemble the content.

  Transport: UDP by default (:socket :host :port). For stream faces, pass
  :face (discovery connection) and :face-maker (fn [] new-face) so each
  parallel worker gets its own connection."
  (:require [icn-clj.face.udp :as udp]
            [icn-clj.face.stream :as stream]
            [icn-clj.consumer :as consumer]
            [icn-clj.packet :as pkt]
            [icn-clj.name :as name]
            [icn-clj.tlv :as tlv]))

(defn- segment-number
  "Parse the final component as a non-negative integer, else nil."
  [components]
  (when (seq components)
    (let [s (name/component-at components (dec (count components)))]
      (when (re-matches #"[0-9]+" s)
        (Long/parseLong s)))))

(defn discover!
  "Exact Interest for <name>/latest (version pointer Data whose content is
  the version string), then segment 0 for the FinalBlockId. Returns
  {:version string, :prefix components (name + version), :segment-0 parsed,
  :final-block-id n}. Never uses CanBePrefix, so cached descendants (KEY
  certificates, stale versions) cannot shadow the discovery."
  [{:keys [name retx timeout-ms verifier] :as opts}]
  (let [pointer-interest (pkt/encode-interest
                          {:name (name/append name "latest")
                           ;; MustBeFresh: the content store must not hand out
                           ;; a /latest pointer cached from an earlier producer
                           ;; instance, which would point at a dead version.
                           :must-be-fresh? true})
        {:keys [parsed]} (consumer/fetch! (assoc opts
                                                 :interest pointer-interest
                                                 :retx retx
                                                 :timeout-ms timeout-ms
                                                 :verifier verifier))
        version (tlv/utf8-str (:content parsed))
        prefix (name/append name version)
        seg0 (consumer/fetch! (assoc opts
                                     :interest (pkt/encode-interest
                                                {:name (name/append prefix "0")})
                                     :retx retx
                                     :timeout-ms timeout-ms
                                     :verifier verifier))
        parsed0 (:parsed seg0)]
    {:version version
     :prefix prefix
     :segment-0 parsed0
     :final-block-id (or (:final-block-id (:meta parsed0)) 0)}))

(defn- fetch-segment!
  "Fetch one segment by exact name over its own connection/socket."
  [{:keys [host port prefix segment verifier retx timeout-ms face-maker]}]
  (let [stream? (some? face-maker)
        face (if stream? (face-maker) (udp/open 0))]
    (try
      (let [interest (pkt/encode-interest
                      {:name (name/append prefix (str segment))})
            base {:interest interest :retx retx :timeout-ms timeout-ms
                  :verifier verifier}
            {:keys [parsed]} (consumer/fetch!
                              (if stream?
                                (assoc base :face face)
                                (assoc base :socket face :host host :port port)))]
        {:segment segment :data parsed})
      (finally
        (if stream? (stream/close! face) (udp/close! face))))))

(defn segmented-fetch!
  "Fetch every segment of the object named `name` and concatenate contents.

  opts: :name, :verifier, :retx (default 1), :timeout-ms (default 4000),
  :must-be-fresh? (discovery), :parallel (default 4), and either
    :socket :host :port  (UDP, one socket per worker) or
    :face + :face-maker  (stream; discovery on :face, one new connection per
                          worker via (face-maker))

  Returns {:prefix components, :version string-or-nil, :final-block-id n,
           :segments n, :content bytes (concatenated), :verified bool}."
  [{:keys [name verifier retx timeout-ms parallel]
    :or {retx 1 timeout-ms 4000}
    :as opts}]
  (let [{:keys [version prefix segment-0 final-block-id]} (discover! opts)
        total (inc final-block-id)
        remaining (remove #(= % 0) (range total))
        window (max 1 (or parallel 4))
        fetched (atom {0 segment-0})
        ;; round-robin partition of the remaining segment numbers, one
        ;; deterministic list per worker (no shared mutable queue)
        workers (doall
                 (for [w (range (min window (count remaining)))]
                   (future
                     (doseq [s (take-nth window (drop w remaining))]
                       (swap! fetched assoc s
                              (:data (fetch-segment!
                                      (assoc opts :prefix prefix :segment s))))))))]
    (run! deref workers)
    (when-not (every? #(contains? @fetched %) (range total))
      (throw (ex-info "missing segments" {:expected total
                                          :got (count @fetched)})))
    {:prefix prefix
     :version version
     :final-block-id final-block-id
     :segments total
     :content (apply tlv/cat-bytes
                     (map #(:content (get @fetched %)) (range total)))
     :verified (boolean verifier)}))
