(ns icn-clj.producer
  "Producers: turn incoming Interests into Data packets.
  handle-interest is the pure core; run! is the serving loop."
  (:require [icn-clj.lp :as lp]
            [icn-clj.packet :as pkt]
            [icn-clj.face.udp :as udp]))

(defn handle-interest
  "Parse (and LP-unwrap) a wire packet. When it is an Interest, call
  (handler interest-map); the handler returns encoded Data bytes or nil.
  Returns the handler's result."
  [handler ^bytes payload]
  (when-let [interest (pkt/parse-interest (lp/unwrap payload))]
    (handler interest)))

(defn serve-with-handler!
  "Serve forever on a UDP socket, reading the handler from an atom on every
  request. Redefine the handler from the REPL (reset! handler-atom ...) to
  change the producer's behavior without restarting the serving thread."
  [^java.net.DatagramSocket socket handler-atom]
  (loop []
    (let [{:keys [payload host port]} (udp/receive! socket)]
      (try
        (when-let [data (handle-interest @handler-atom payload)]
          (udp/send! socket data host port))
        (catch Exception e
          (binding [*out* *err*]
            (println (str "icn-clj.producer: " (.getMessage e))))))
      (recur))))

(defn serve!
  "Serve forever on a UDP socket. For each incoming datagram, calls
  (handler interest-map); a non-nil result (encoded Data bytes) is sent back
  to the source address. Never returns."
  [^java.net.DatagramSocket socket handler]
  (serve-with-handler! socket (atom handler)))
