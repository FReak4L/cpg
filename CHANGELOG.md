# Changelog

## [0.1.2](https://github.com/FReak4L/cpg/compare/v0.1.1...v0.1.2) (2026-12-01)


### Features

* **webui:** borderless stepper, calm status animation, checkmark step 3 & softer light palette ([#9](https://github.com/FReak4L/cpg/issues/9)) ([6673807](https://github.com/FReak4L/cpg/commit/667380780e9f48d3fa7683880029e972caac1e20))
* **webui:** sharpen subtle security micro-dot background & card-to-canvas contrast ([#10](https://github.com/FReak4L/cpg/issues/10)) ([e2c79e0](https://github.com/FReak4L/cpg/commit/e2c79e05558733935eb3929136b93fb849708b93))


### Performance

* **ci:** make GitHub Actions PR checks blazingly fast (~45s) ([#7](https://github.com/FReak4L/cpg/issues/7)) ([8e18e6b](https://github.com/FReak4L/cpg/commit/8e18e6bea574cd4c36fd63c85ddb38f8a7430537))

## [0.1.1](https://github.com/FReak4L/cpg/compare/v0.1.0...v0.1.1) (2026-11-30)


### Features

* **crypto-chains,server,webui:** add live on-chain fee & congestion ranker and minimal coin-network + time/fee checkout rows ([d2c7cac](https://github.com/FReak4L/cpg/commit/d2c7cac1b07d41d74125ba246b10df7a89a0611f))
* **crypto-gateway:** add airlock HD isolation, AML gate, anti-phishing, ALTCHA links and watcher ([cf3bc98](https://github.com/FReak4L/cpg/commit/cf3bc98b71620648a70a56d93706f56efe3b1c0b))
* **crypto-gateway:** add Clean-Sweep offline verifier and v5.4 Task 7 server audit fixes ([0faee3b](https://github.com/FReak4L/cpg/commit/0faee3b1bd42e220c78f5f8ac2b337d5f28998f4))
* **crypto-gateway:** add cryptopay-chains zero-cex oracles, SSRF blocker and 2-of-N RPC quorum ([d200c6d](https://github.com/FReak4L/cpg/commit/d200c6d124b389bf7f999aa5a807bdfe7f2dd074))
* **crypto-gateway:** add cryptopay-crypto 3-domain crypto and watch-only guards ([2ddb1d0](https://github.com/FReak4L/cpg/commit/2ddb1d022c42a016045637c6051596af82af9da0))
* **crypto-gateway:** add cryptopay-offline-keygen air-gapped CLI ([48d47ee](https://github.com/FReak4L/cpg/commit/48d47ee8b4280de14870eff5e49677652c582009))
* **crypto-gateway:** add cryptopay-risk 256KiB bloom, 0-100 risk engine, ALTCHA PoW and BiDi sanitizer ([bd60832](https://github.com/FReak4L/cpg/commit/bd60832998bdad6bacb9f0932f982e4e810b1092))
* **crypto-gateway:** add cryptopay-server axum API, PG16 ledger/outbox, SSE and TOTP admin ([763bf6a](https://github.com/FReak4L/cpg/commit/763bf6a0280bf8f650043fc10c00d8b811a61c57))
* **crypto-gateway:** add cryptopay-types workspace crate and policy config ([a15b5b7](https://github.com/FReak4L/cpg/commit/a15b5b7bc484cb2a2cc939dca8d1fbe3b5bcb083))
* **crypto-gateway:** add Ed25519 create-response attestation and callback invoice query ([37cf470](https://github.com/FReak4L/cpg/commit/37cf470566721f41c55089c6ddc7a8f6971588b4))
* **crypto-gateway:** add embedded RTL checkout, link and admin webui assets ([32b7e44](https://github.com/FReak4L/cpg/commit/32b7e44eda4c04751274bed8b2f82de3cc4e944f))
* **crypto-gateway:** add initial PG16 watch-only schema migration ([c0256db](https://github.com/FReak4L/cpg/commit/c0256dbb92e96e6b226fcdd6f627cac54ce7dbd6))
* **crypto-gateway:** add live freeze/sanctions probers, GoPlus, KYT plugin and feed syncer ([2de9e2e](https://github.com/FReak4L/cpg/commit/2de9e2ec47a9486012f81706a3d6ee6b933feff3))
* **crypto-gateway:** add live synced fee age, coin/stepper contrast polish, GET /v1/bridge/info, and signed merchant/fee cards in /admin ([1f6a830](https://github.com/FReak4L/cpg/commit/1f6a83047d0d681fe7ea461052bcb67698e35f90))
* **crypto-gateway:** add phase 2 error and FSM quote/rail-switch seam to cryptopay-types ([1c03379](https://github.com/FReak4L/cpg/commit/1c0337935fa544e03e97bf90d7719fb5e1d642d7))
* **crypto-gateway:** add quarantine FSM state, risk errors and repo compatibility ([988a92a](https://github.com/FReak4L/cpg/commit/988a92a3e21c32dfd91d16339bb71b46a6202323))
* **crypto-gateway:** add seed-admin TOTP bootstrap, gen-ed25519, KYT env loader, v2 manifest example and Dockerfile ([bb0a7a8](https://github.com/FReak4L/cpg/commit/bb0a7a8949ce80ce8ce062938c23320e21fd9d15))
* **crypto-gateway:** add TON native 2-of-2 quorum, bounced fix and 2-of-N reorg verifier ([96125be](https://github.com/FReak4L/cpg/commit/96125be710d83561f914803c2b83974e35e1ee2f))
* **crypto-gateway:** add v5.4 airlock, risk scoring and threat-intel PG16 schema ([ef0d097](https://github.com/FReak4L/cpg/commit/ef0d097335bcd45c40e7d87744f58371ed6f7839))
* **crypto-gateway:** update embedded RTL webui for v5.4 anti-phishing and ALTCHA ([9328d97](https://github.com/FReak4L/cpg/commit/9328d976acf9b261af7ad7c613db0c06c7ce3eeb))
* **crypto-webui,server:** refine chrome contrast, typography weights, 15s anti-phishing return countdown, and signed merchant/gateway footers ([74ba28f](https://github.com/FReak4L/cpg/commit/74ba28f80b66013bf7e136c364bc5d066be96f40))
* **crypto-webui:** 2H-2026 iOS Liquid Glass, circle-free stepper/checkmarks & full-bg official brand SVGs ([824dc9f](https://github.com/FReak4L/cpg/commit/824dc9faa71c734f6ea4e174dc3752abf2612abd))
* **crypto-webui:** add 3-step progressive visual focus hierarchy with compact dimmed completed/upcoming cards ([a22ab3a](https://github.com/FReak4L/cpg/commit/a22ab3afd225194e098c6b28e204d0435c0e8439))
* **crypto-webui:** add product thumbnail, storefront-matched typography, explicit BEP-20/TRC-20 network labels and transaction transparency ([d84f661](https://github.com/FReak4L/cpg/commit/d84f661492117024c104d812ec55abe9f8a559cd))
* **crypto-webui:** Apple iOS minimal trust theme & exchange 3-step checkout stepper ([ee37281](https://github.com/FReak4L/cpg/commit/ee3728196875de7767110776286c6be648e01539))
* **crypto-webui:** embed official web3icons brand SVGs, calm trust animations & perf/UX hardening ([55d7794](https://github.com/FReak4L/cpg/commit/55d77942e496f5c3c13b3905a10fd30a8aacbdc3))
* **crypto-webui:** Mobbin 2-tier rail UX, TON memo copy, and Back/bfcache resilience ([7437018](https://github.com/FReak4L/cpg/commit/74370182584309486e56ddc2bca17737fbe4d147))
* **oss:** add frozen v1 bridge contract golden tests and OSS foundation ([#1](https://github.com/FReak4L/cpg/issues/1)) ([39594f8](https://github.com/FReak4L/cpg/commit/39594f80f42f77109cbdbb4edea20f07d9d9410e))


### Bug Fixes

* **ci:** target workspace.package.version in release-please-config.json ([#3](https://github.com/FReak4L/cpg/issues/3)) ([29c0d31](https://github.com/FReak4L/cpg/commit/29c0d31f98ee370d13bfa8ccfdd8e10fe21cdbd0))
* **crypto-gateway:** harden cryptopay-risk across 12 red-team findings and add adversarial audit tests ([cb797c9](https://github.com/FReak4L/cpg/commit/cb797c9948a84a1596d46e7fef41676e8624f66f))
* **crypto-webui:** self-host IRANYekanXVF font, vector SVG crypto/SF icons & 8pt pixel math ([5087055](https://github.com/FReak4L/cpg/commit/508705534448724abbf4d0da2cb1825cc1e64692))


### Documentation

* **crypto-gateway:** add comprehensive offline keygen, deploy, security, ops and API reference docs ([a3e08f6](https://github.com/FReak4L/cpg/commit/a3e08f6b222373b40221e3e7992eb2ec9647d12f))
