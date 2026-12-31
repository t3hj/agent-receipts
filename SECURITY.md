# Security policy

## Reporting a problem

Please do not open a public issue with exploit details, and never
test against someone else's repository. Use GitHub's private
vulnerability reporting for this repository if it is available
(Security tab), describing the threat-model gap and a minimal
reproduction against your own checkout.

A ledger that verifies when it should not, a redaction miss that
leaks a credential into a receipt, and a summary that can be forged
all count as security problems here.

## Supported versions

Only the latest release is supported. The package is early
(0.1.0, alpha), so fixes land in a new release and the `v1` Action
tag moves to it; pin a full commit SHA if you need a fixed build.

## Limits worth knowing

Receipts prove a record was not altered after it was written. They
do not prove the claims inside a receipt are true, and anyone with
write access can start a fresh ledger. Redaction is best effort.
See the threat model in the README before relying on this in CI.
