# Changelog

## [0.2.1](https://github.com/FReak4L/cpg/compare/v0.2.0...v0.2.1) (2026-12-11)


### Features

* **brand,webui:** add minimal hollow-coin logo, usdtapi-style visuals, and subtle WebUI micro-radius ([2e2a890](https://github.com/FReak4L/cpg/commit/2e2a890a59175a1dfd9f662af7daa65e0b7a5f08))


### Bug Fixes

* **airlock:** close PG16 FOR KEY SHARE race, quarantine laundering, cross-rail race, and late-taint skip ([4f70a44](https://github.com/FReak4L/cpg/commit/4f70a443536e65ddabfac4d3d7c193c8a748971e))
* **airlock:** handle invalidated claim rows, audited Yellow overrides, delta child risk, and late Green reconcile ([55a59e0](https://github.com/FReak4L/cpg/commit/55a59e04784a8a14f6882e961b13a43feda888fe))
* **airlock:** non-blocking claim group lock, ordered parent-child approval, and accurate peer-taint outcomes ([394a021](https://github.com/FReak4L/cpg/commit/394a0217d54cdda9006b7765d3c377c542e85c00))
* **airlock:** propagate NOWAIT through claim trigger, persist busy-page scan cursor, and prove lock order ([74d6cd1](https://github.com/FReak4L/cpg/commit/74d6cd1e2028aeea41e74351c8994da1b6166081))
* **airlock:** restrict hard veto to deposit-backed assessments, enforce velocity caps, and filter Mode A export ([aa8ff2a](https://github.com/FReak4L/cpg/commit/aa8ff2a9a1e396794147ddc7b57790ef8344af31))
* **airlock:** serialize shared-address quarantine checks, preserve airlock_pool producer, and use wall-clock leases ([dc96863](https://github.com/FReak4L/cpg/commit/dc96863a0c928b0c3a32f4cfb89fbd1509bb02c9))
* **chains:** dedupe quorum by normalized host, harden TWAP/fees/RPC hash checks, and block IPv6 transitions ([8a156fc](https://github.com/FReak4L/cpg/commit/8a156fc73dcb436feccd97381de1bb8c5b1706c9))
* **core:** use random test nonce for CodeQL, reject missing RPC result in reorg, and allow TON pool manifests ([d98ba71](https://github.com/FReak4L/cpg/commit/d98ba71481bb9029485f5758ecc08d68abc6ae5c))
* **crypto,risk:** enforce strict Ed25519, weak TON pubkey check, fail-closed TON AML, and TRON hex41 GoPlus ([e03cdfb](https://github.com/FReak4L/cpg/commit/e03cdfb0c54e4f5624aff3d713a1025275d3df61))
* **keygen:** guard init-root with O_EXCL, add bidirectional xpub overlap check, and harden sweep verifier ([1ff8395](https://github.com/FReak4L/cpg/commit/1ff8395f25318e50a7d23a06dbfa768d0325c843))
* **signer,keygen,docs:** pin positive Jetton digest vector, validate ton_jetton_wallets offline, and document upgrade ([79e28da](https://github.com/FReak4L/cpg/commit/79e28da4c76c98871eff4023d4dd4dcd4d81918c))
* **signer:** pin TON Jetton destination/amount, cap TRON fee_limit, and add 64-task ledger stress test ([73fa0b7](https://github.com/FReak4L/cpg/commit/73fa0b77c9a45e95164a0a4db196acef23561f6a))


### Documentation

* **readme:** wrap brand wordmark picture in top-level h1 heading ([e0fb72c](https://github.com/FReak4L/cpg/commit/e0fb72c386d68f7784ececb17130b9af42cd153e))

## [0.2.0](https://github.com/FReak4L/cpg/compare/v0.1.3...v0.2.0) (2026-12-11)


### Features

* **admin:** expose authenticated GET /admin/api/gas-station telemetry endpoint ([b2bf63e](https://github.com/FReak4L/cpg/commit/b2bf63e13bcc5b2c34975ffa556650c0275ea289))
* **airlock:** add opt-in Mode B auto-sweep saga, secondary KYT gate, and RBF planner ([df2bf5c](https://github.com/FReak4L/cpg/commit/df2bf5c0b5a93f8fe2b81c78cc35b937d9b610d0))
* **crypto:** derive deterministic TON Wallet v4R2 StateInit subwallets ([9ea61ab](https://github.com/FReak4L/cpg/commit/9ea61ab5714799b99cf251253f4fec51849fac04))
* **db:** add 0006 auto-sweep & gas station schema with zero-taint trigger ([8bd4cc3](https://github.com/FReak4L/cpg/commit/8bd4cc30b0664e3ec0a8590b786d6ea4a9332d0b))
* **gas-station:** add pure-integer EVM/TRON/TON gas planners with proptest invariants ([9cbf83c](https://github.com/FReak4L/cpg/commit/9cbf83cfb49f82734fb0be6336b1aac78356d2fa))
* include live network fee in deposit quotes, harden FSM/watcher/ledger, and refine frontend craft ([dbc2326](https://github.com/FReak4L/cpg/commit/dbc23263469c2e714b2d0613633ee9caa0f7342a))
* **reorg:** cancel in-flight sweep jobs inside mark_invoice_reorged_tx with PG16 E2E proof ([ba5be42](https://github.com/FReak4L/cpg/commit/ba5be42d791709d91c2f351247f6ed7dc5cff263))
* **signer:** add isolated destination-pinned cryptopay-signer crate ([dead828](https://github.com/FReak4L/cpg/commit/dead828f54aa98d69be3f476117ee4be0c2d23b3))
* **webui:** build 7-view Swiss Clearinghouse admin.html console (Invoices, Airlock Sweep, AML Triage, Webhooks/DLQ, Light/Dark, FA/EN) ([ab2a834](https://github.com/FReak4L/cpg/commit/ab2a83430d46bbcb7ab2e596ed1e85bf8d62cee0))
* **webui:** overhaul checkout.html to Swiss Clearinghouse architectural ledger with 10-state & error matrix ([7c2881a](https://github.com/FReak4L/cpg/commit/7c2881ad5c051fe763bf9ce311c57858ed14cc76))
* **webui:** upgrade commerce icons to H2-2026 duotone squircle style & Gram/TON hybrid icon ([#22](https://github.com/FReak4L/cpg/issues/22)) ([f83daab](https://github.com/FReak4L/cpg/commit/f83daab4d1792eec233680d6de537ca132bce068))
* **webui:** upgrade link.html to Swiss Clearinghouse voucher with Light/Dark theme, 13-locale selector & explicit error/retry states ([32019e9](https://github.com/FReak4L/cpg/commit/32019e9fc1061506f56ec85ad9d8f73f236a0c44))


### Bug Fixes

* **airlock:** add Mode B producer, post-soak canonicality, invoice-first locking, Yellow hold, and idempotent RBF ([725c018](https://github.com/FReak4L/cpg/commit/725c01884d58b6d12fabfbdf11d97c511c9f4604))
* **airlock:** enforce invoice-first claims, Delta Top-Up screening, quorum hash reorg check, and cursor producer ([2d28c4e](https://github.com/FReak4L/cpg/commit/2d28c4ecf9a411f2a890fb680938557e15d89d74))
* **airlock:** harden Mode B auto-sweep saga, KYT fencing, idempotent nonce/RBF, and server worker ([34cba38](https://github.com/FReak4L/cpg/commit/34cba384746ec766733328c06cffb50d39161025))
* **airlock:** remove silent Cold Vault xpub fallback and burn quarantined shared-pool addresses (C5) ([be1960a](https://github.com/FReak4L/cpg/commit/be1960a8b134c227e0ff0167319b1190cba58d00))
* **chains:** tighten Arbitrum stale budget, guard TRON 200-OK reorg errors, filter log contract before ABI decode ([eea6b6a](https://github.com/FReak4L/cpg/commit/eea6b6a515a34f7c0ae7cc2f6ca965b1fcd7a7b0))
* **ci:** guard fromJson in release-please when outputs.pr is empty on release creation ([#20](https://github.com/FReak4L/cpg/issues/20)) ([e3f6209](https://github.com/FReak4L/cpg/commit/e3f62090ce0d61228361e0732b1528a55cdcebf2))
* close pre-merge watcher/ledger/UX blockers and minimize checkout copy ([7606ae0](https://github.com/FReak4L/cpg/commit/7606ae0cdd1a0622e98db7cd2e6277abecd92b41))
* **core:** sub-cent micro-slots, TXID anti-frontrun, 7-chain cursor watcher, trusted-proxy IP & checkout UX ([2273232](https://github.com/FReak4L/cpg/commit/227323222d598a6f652508471dd5b2e9c4de77a0))
* **db:** harden 0006 sweep triggers against source substitution, EQ/UQ self-sweep, and quarantine races ([01167c3](https://github.com/FReak4L/cpg/commit/01167c35b4d648cfff2988d59cd1ba6379808c31))
* **deps:** upgrade serde_json to 1.0.157 and refresh yanked lockfile crates ([65dc8c5](https://github.com/FReak4L/cpg/commit/65dc8c56c3e8684643c5110293501dd01dd369eb))
* enforce chunk head coverage for EVM log cursor and lock parent/child in settlement order ([88cdc4e](https://github.com/FReak4L/cpg/commit/88cdc4eb05588b73f5e14ac5d4dd7cd357a34a5d))
* **feeds,bloom:** reject 3xx redirect empty feeds, wire 15m ETag sync, and add Bloom overflow fallback (M7) ([7b447e2](https://github.com/FReak4L/cpg/commit/7b447e213f03cc4522f978c76a8acd5455dc1bfc))
* **fsm,watcher,repo:** allow post-settlement taint quarantine and watch unswept HD Airlock addresses (C1) ([fcd170b](https://github.com/FReak4L/cpg/commit/fcd170b8b0753871b7eef5344a707db0099d0233))
* **gas-station:** align TON Jetton mode=3 with cryptopay-signer and validate EVM gas bounds ([bd489b9](https://github.com/FReak4L/cpg/commit/bd489b94175207899689ebcaa48dfb9b57252fe7))
* harden quorum errors, reorg reserve accounting, TON memo claims, and expired UI controls ([b9816be](https://github.com/FReak4L/cpg/commit/b9816be2d61358712a120050170ff8984f44c525))
* live network fee quoting, micro-slot concurrency, watcher/FSM hardening, and checkout UX ([5c71d52](https://github.com/FReak4L/cpg/commit/5c71d5276eb90ce29be2623d9006b582f24b73e1))
* **outbox,admin:** align 24h webhook retry backoff, sign path_and_query, and add admin webhook/invoice/logout APIs (M6, M8) ([8ade132](https://github.com/FReak4L/cpg/commit/8ade132db2ab49a44256251035597d7c0dc3a10f))
* **quote,oracle:** enforce fresh-subwallet floors on HD airlock, evict depegged quotes, and wire ChainCircuitBreaker mutations (M2, M5) ([f0719c3](https://github.com/FReak4L/cpg/commit/f0719c3a55102ef8c11e50825698635bce44c558))
* **repo,routes,sql:** quantize HD delta top-ups, guard SSE revision, and split 0005 constraint validation ([89bf57d](https://github.com/FReak4L/cpg/commit/89bf57d80b604b96ebfbb187cbb576935e5ad159))
* **repo:** prevent approve_clean double-credit, log manual_review row, and reconcile delta parent (C4) ([97c671c](https://github.com/FReak4L/cpg/commit/97c671c32310cc0e81dda6dcca42fc6528533d22))
* resolve remaining CodeRabbit reorg/quorum/startup items and minimalize checkout UI ([7888f6e](https://github.com/FReak4L/cpg/commit/7888f6e1714b101ab65a45ffb9a920712bc2727a))
* **risk:** fail closed on degraded screening, partial L1 freeze outage, KYT errors, and decimal KYT scores (C3) ([83a9471](https://github.com/FReak4L/cpg/commit/83a9471ca386378dbd86a6a2b7934cbd03b6ca9a))
* **security,keygen:** guard metadata overwrite, enforce link allowed_rails, prune nonces, and harden offline manifest verifier (M3, M8) ([c5c6a84](https://github.com/FReak4L/cpg/commit/c5c6a849552324d40ffbf782ce4a4634afbec22a))
* **security:** trust only loopback proxies by default (close CWE-348) ([6d5f949](https://github.com/FReak4L/cpg/commit/6d5f94926e2d7224a889b33e725bfd29287c6c3a))
* **signer:** canonical TL-B TON MessageRelaxed hash (@ton/core verified) and persistent 24h GasTopUp ledger (CWE-799) ([6c3db64](https://github.com/FReak4L/cpg/commit/6c3db640dd38e705fd41935cf67ae49eeab12a96))
* **signer:** harden purpose-isolated keys, CWE-770/1284 bounds, TON v4R2 TVM cell hash, and CodeQL alerts ([dd904d3](https://github.com/FReak4L/cpg/commit/dd904d3323242ab9870c7c35ef9ee55f3655eda7))
* **signer:** use sliding per-reservation 24h GasTopUp window to block boundary double-spend (CWE-863) ([95a7fe6](https://github.com/FReak4L/cpg/commit/95a7fe686956a8e48fdf9b4e825834e90ea40214))
* unwind parent reserves on any reorg, emit parent reorg webhooks, paginate TON, and guard decimal commas ([ae0d4c1](https://github.com/FReak4L/cpg/commit/ae0d4c1b78d58bfa83c4eac5317eef41ca88dc5f))
* **watcher,ton:** split TON Jetton cursor, match TONAPI trace, clamp EVM lag, add native EVM scan & TON dust floor ([317f814](https://github.com/FReak4L/cpg/commit/317f8147898c6d8c93ca375dcf8123f127a8d1e9))
* **webui:** address all CodeRabbit safety and UX findings in admin.html ([69d21eb](https://github.com/FReak4L/cpg/commit/69d21ebebbf254ecb8f0dc67269381854ce1a08e))
* **webui:** guard Enter before link load, apply 429 cooldown to Continue, and handle PoW challenge errors ([7568fd0](https://github.com/FReak4L/cpg/commit/7568fd0cb7c87d84ce8f467c0e92e04219244004))
* **webui:** guard overview completions with session generation counter on sign-out in admin.html ([8b2d42d](https://github.com/FReak4L/cpg/commit/8b2d42de5094e9642b0bdcb3465ec2389f4f6a88))
* **webui:** handle 429 retry cooldown, stale i18n races, and operation-aware retry in link.html ([ce5f27d](https://github.com/FReak4L/cpg/commit/ce5f27d2d458a583a725dd6bb712ec98beae211b))
* **webui:** re-render visible error and status messages on locale switch in link.html ([2bacf8b](https://github.com/FReak4L/cpg/commit/2bacf8b30b05229584ced31cc19417b3890d581b))
* **webui:** restore ARIA live regions & button types, fix 5xx error text, and load /v1/i18n/{lang} on link.html ([74d73e3](https://github.com/FReak4L/cpg/commit/74d73e38d1c4859a767ad78c25b270091cfac28d))
* **webui:** sync aria-pressed on theme toggle and raise dark-mode button contrast to 6.23:1 ([7aa70cd](https://github.com/FReak4L/cpg/commit/7aa70cd6481e29b1ceb7d078c7b99bb6ace5f464))


### Performance

* **signer:** maintain O(1) running total and reservation cap on sliding 24h GasTopUp window ([f2389ea](https://github.com/FReak4L/cpg/commit/f2389eac733961e8624e807b82d4b48f810dceff))


### Documentation

* **airlock:** add Mode B auto-sweep, isolated cryptopay-signer, and gas station runbook ([664f0e1](https://github.com/FReak4L/cpg/commit/664f0e19fbec1ad9f520d400ccab798bfb509a39))
* **crates:** add standardized READMEs for types, crypto, chains, and risk crates ([129e777](https://github.com/FReak4L/cpg/commit/129e7771dfc3845db7bf2b5a9602b60b84dde347))
* **deploy:** document CRYPTOPAY_TRUSTED_PROXY_CIDRS for Traefik and prepare v0.2.0 ([304a6d3](https://github.com/FReak4L/cpg/commit/304a6d35e88a426f3c32c895e1271344522c89f4))
* **readme,api:** document Dual-Mode Airlock, Swiss Clearinghouse WebUI, 0006 schema, and new admin endpoints ([4e63b1b](https://github.com/FReak4L/cpg/commit/4e63b1b93fc086a4d1148f902f31fdf234028fc3))
* **readme:** clarify 50 joined chain_txs row limit in reorg monitor ([926c50c](https://github.com/FReak4L/cpg/commit/926c50c83f066974dd50636fc4b6d3ff47b3820f))
* **readme:** clarify TON airlock pool, reorg 50-row cap, DNS prereq, and delta/xpub edge cases ([f1408f0](https://github.com/FReak4L/cpg/commit/f1408f0d1c6d1761f3d31b28a45a85808f547cb6))
* **readme:** tighten factual accuracy across all 14 subsystem READMEs ([933d32d](https://github.com/FReak4L/cpg/commit/933d32d6d71bda12d55da2a3da5511a0947cb533))
* **root,ops:** add root, docs hub, deploy, migrations, and fuzz READMEs and resolve PR [#36](https://github.com/FReak4L/cpg/issues/36) review facts ([b326b4e](https://github.com/FReak4L/cpg/commit/b326b4ef4a8e80f3448b32e62f601affbdea8818))
* **runtime:** add standardized READMEs for server, webui, i18n, signer, and offline-keygen ([3856e3f](https://github.com/FReak4L/cpg/commit/3856e3ff8be77e0e433548b25be8b58af9f75a68))

## [0.1.3](https://github.com/FReak4L/cpg/compare/v0.1.2...v0.1.3) (2026-12-01)


### Features

* **i18n:** [Stack 1/2] modular 13-locale JSON catalog & hardened /v1/i18n endpoint ([#13](https://github.com/FReak4L/cpg/issues/13)) ([3b4bb87](https://github.com/FReak4L/cpg/commit/3b4bb8779730e2109d82b6591983e19c8a912587))
* **security,webui,ci:** real Ed25519 checkout status, Cloudflare email receipt, concise trust copy & Sigstore release signing ([#19](https://github.com/FReak4L/cpg/issues/19)) ([ba21662](https://github.com/FReak4L/cpg/commit/ba216623d86bea888f2709f7acf9792a4b8f863b))
* **webui:** add 13-language colored SVG flag menu & hardened modular i18n loader ([#15](https://github.com/FReak4L/cpg/issues/15)) ([db27190](https://github.com/FReak4L/cpg/commit/db2719070215101d04505f3f74ea4a6244c6a9ef))


### Bug Fixes

* **security,ci:** complete RFC 9110 Accept-Encoding, Release Please sync, CodeQL PR SAST, and Rust fuzz targets ([#18](https://github.com/FReak4L/cpg/issues/18)) ([a282219](https://github.com/FReak4L/cpg/commit/a282219411c40fcd8a2a0b332c464ef3ad43cf0a))
* **security,ci:** resolve CodeRabbit audit findings and gate LTR font download ([#16](https://github.com/FReak4L/cpg/issues/16)) ([fcaac1b](https://github.com/FReak4L/cpg/commit/fcaac1b12507f7c5627f628a469591d6c36ff572))
* **security:** resolve CodeQL and OpenSSF Scorecard code-scanning alerts ([#11](https://github.com/FReak4L/cpg/issues/11)) ([87108f5](https://github.com/FReak4L/cpg/commit/87108f51869e24325a8b07ff4e0ec94da282ada4))


### Performance

* **webui:** [Stack B/2] build-time Brotli-11/Gzip-9 pre-compression & zero-font LTR delivery ([#17](https://github.com/FReak4L/cpg/issues/17)) ([6dd8820](https://github.com/FReak4L/cpg/commit/6dd8820f4b44376d158b4a637a15f2523a7a0e56))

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
