(ns icn-clj.test-runner
  (:require [clojure.test :as t]
            [icn-clj.tlv-test]
            [icn-clj.name-test]
            [icn-clj.security-test]
            [icn-clj.packet-test]
            [icn-clj.lp-test]
            [icn-clj.stream-test]
            [icn-clj.producer-consumer-test]
            [icn-clj.segmented-test]
            [icn-clj.trust-test]
            [icn-clj.reflexive-test]))

(defn -main [& _]
  (let [{:keys [fail error]}
        (apply t/run-tests '[icn-clj.tlv-test
                             icn-clj.name-test
                             icn-clj.security-test
                             icn-clj.packet-test
                             icn-clj.lp-test
                             icn-clj.stream-test
                             icn-clj.producer-consumer-test
                             icn-clj.segmented-test
                             icn-clj.trust-test
                             icn-clj.reflexive-test])]
    (shutdown-agents)
    (System/exit (if (and (zero? fail) (zero? error)) 0 1))))
