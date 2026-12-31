# Reflexive Forwarding interop tests (icn-clj <-> Go)

`rf-interop.sh` proves the icn-clj implementation of
[draft-irtf-icnrg-reflexive-forwarding](https://datatracker.ietf.org/doc/draft-irtf-icnrg-reflexive-forwarding/)
(NDN-RF/1 wire profile) is byte-compatible with the reference Go
implementation from [dku/icn-reflexive-forwarding](https://github.com/dku/icn-reflexive-forwarding),
by running both directions through a patched NDNd forwarder:

```
Direction 1:  icn-clj consumer (examples/rf_consumer.clj, UDP face)
                  -> NDNd (reflexive patch, UDP 16367)
                  -> Go producer (ndnd/apps/rfproducer, Unix face)

Direction 2:  Go consumer (ndnd/apps/rfconsumer, Unix face)
                  -> NDNd (reflexive patch)
                  -> icn-clj producer (examples/rf_producer.clj, UDP face)
```

Each direction runs on its own NDNd instance (Unix socket + a dedicated UDP
listener) and asserts both the application milestones (SENT-TI / GOT-RI /
SENT-RD / GOT-TD / RD-NOT-CACHED / ALL-CHECKS-PASSED on the consumer side,
GOT-TI / GOT-RD / SENT-TD / GOT-RD-FOLLOWUP on the producer side) and the
forwarder behavior in the NDNd TRACE log (template added, Reflexive Interest
forwarded via the template, template removed at the Trigger Data, follow-up
Reflexive Interest processed normally without a template).

## Prerequisites

* `go` and `clojure` on `PATH`.
* An ndnd source checkout with the reflexive-forwarding patches applied
  (the `ndnd/` patches and files of icn-reflexive-forwarding, or the prepared
  `ndnd/` tree of a build workspace). Default: `~/Documents/ndn-reflexive/ndnd`.

## Run

```sh
./interop/rf-interop.sh [NDND_ROOT]
```

The Go apps and the patched NDNd binary are rebuilt into `/tmp/ndn-reflexive-clj`
on every run. UDP test ports 16367 (forwarder) and 16368 (icn-clj producer)
and the Unix socket under `/tmp/ndn-reflexive-clj` are reclaimed first;
NDNd's dev ports 6363/9696 are never touched, so the script coexists with a
running dev forwarder.

## Without a forwarder

The library also runs the exchange forwarder-free over UDP or any stream
face: see the unit tests `test/icn_clj/reflexive_test.clj`
(`udp-loopback-exchange`, `tcp-loopback-exchange`) and the `icn-clj.reflexive`
namespace docstring.
