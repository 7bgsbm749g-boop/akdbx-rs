# Shown-once secrets and service sinks (0.20.0)

`pin-password-target --mode read` pins one focused element that
shows a secret, with the same exact HTTPS URL, page, frame and same-site frame
checks as password fills. `capture-secret` makes the broker read that element
itself, over its CDP connection or (0.32.0+, `--route extension`) through the
paired extension, sealed in both directions, and save it as a protected custom field of a
new or explicitly selected entry, through the verified encrypted save. The
pin refuses hidden, duplicated, editable, empty, spaced or multi-line targets,
and capture refuses if the element, focus, frame or URL changed. From 0.102.8
(fill extension 0.32.6) a pin also takes a one-line value that its box cuts off at
the end, and reads all of it, when the page lays a see-through layer with exactly the
same text over it so that a person can select the whole value (CDP and extension; an
Android pin still refuses it). Without such a layer a cut-off value refuses: a page can
also split one key between two boxes, and akdbx cannot tell the box with the start from
one that holds the whole key. Text that is fully visible is saved as it is, also when
the page shows the rest of the key in another box. A value with `…` or `•` refuses: it
is a preview, not the key. Other forms, such as `sk-...AbCd` or `sk_live_****AbCd`, are
saved as shown, because a real key can hold those characters. Pins accept
focus only, because X11 Chromium publishes selected text to PRIMARY.
`deliver-secret --sink NAME` writes such a field only to an operator-defined
`KEY=VALUE` file sink (`serve --secret-sinks PATH`), atomically and with an
optional fixed restart command. Files of another account go through a
root-owned, socket-activated helper with its own root-owned allowlist; see
[docs/secret-sinks.md](secret-sinks.md). Status advertises
`secret_capture_protocol: 1`, `secret_sink_protocol: 1` and `secret_sinks`, and
from 0.32.0 `extension_capture_protocol: 1`.
Responses are receipts only.
