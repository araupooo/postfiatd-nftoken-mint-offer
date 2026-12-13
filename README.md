# Postfiatd NFToken Mint and Offer Pack

[![CI](https://github.com/araupooo/postfiatd-nftoken-mint-offer/actions/workflows/ci.yml/badge.svg)](https://github.com/araupooo/postfiatd-nftoken-mint-offer/actions/workflows/ci.yml)

Source-referenced assessment of postfiatd NFToken minting, transfer
fees, offer creation/acceptance/cancellation, burning and URI
modification, pinned to `0085a1ff885d6a446369cf73a4430f75af22be55`.

- [Report](nftoken-report.md) — findings C1-C24
- [Inventory](nftoken-inventory.md) — script-extracted surface
- [Claim-evidence index](claim-evidence-index.md)
- [Permalinks](PERMALINKS.md)
- [Fresh-clone reproduction](fresh-clone-repro.md)
- Logs: [extract_inventory.log](scripts/outputs/extract_inventory.log),
  [nftoken_harness.log](scripts/outputs/nftoken_harness.log),
  [SHA256SUMS](scripts/outputs/SHA256SUMS),
  [inventories.json](scripts/outputs/inventories.json)

Reproduce: `cd scripts && sh run_all.sh --verify-digests`
(194 harness cases, 0 failures, 194 distinct digests; inventory
regenerated from pinned git objects with empty diff; tamper and
shrunk-manifest negative tests rejected.)
