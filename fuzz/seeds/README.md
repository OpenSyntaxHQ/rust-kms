# Fuzz seeds

These synthetic inputs exercise framing and bounds. The archive fixtures have
dummy ciphertext and tag bytes and the sealed MEK fixture has no key material.

The HTTP seeds include complete requests and compact budget requests. A budget
request starts with a zero byte, a route index and flags for the byte over the
limit and chunked encoding. The harness expands it at runtime. The remaining
bytes serve as the body prefix. Archive length seeds declare sizes at and above
the manifest bound with a short body. The sealed MEK and journal harnesses check
their exact size limits using the current JSON fixtures padded with whitespace.

For local runs, copy the relevant target's seeds into a disposable corpus
directory first. LibFuzzer writes generated corpus entries into that directory.
