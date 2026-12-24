# Changelog

## [0.2.9](https://github.com/mm503/stallhound/compare/v0.2.8...v0.2.9) (2026-12-24)


### Features

* show each batch of short requests live ([d7b389a](https://github.com/mm503/stallhound/commit/d7b389ae3e4bf4ca76433168663de1211f2f0f5a))

## [0.2.8](https://github.com/mm503/stallhound/compare/v0.2.7...v0.2.8) (2026-12-24)


### Features

* send short requests to 1.1.1.1, over the line the router has active ([7390f73](https://github.com/mm503/stallhound/commit/7390f73bb8be2dd3ee78346e0bbdd0c4c4504e3c))

## [0.2.7](https://github.com/mm503/stallhound/compare/v0.2.6...v0.2.7) (2026-12-24)


### Features

* send short requests in parallel batches, 400 per line ([2f6fa1f](https://github.com/mm503/stallhound/commit/2f6fa1f3e76ec66fd50b28ab428089196e231f5b))

## [0.2.6](https://github.com/mm503/stallhound/compare/v0.2.5...v0.2.6) (2026-12-24)


### Features

* add --short, many small requests to find a few that are delayed ([adb562e](https://github.com/mm503/stallhound/commit/adb562ecf70d8d641dbd6be079b81aa3d78cae94))
* add the http_short target kind ([d7b0f94](https://github.com/mm503/stallhound/commit/d7b0f941a7e4c8b57163bb10999525f6104e3939))
* judge delayed short requests ([98d4e45](https://github.com/mm503/stallhound/commit/98d4e457ed6ef7e5340e0c24e916bff1da68a2db))
* keep addresses reserved for the backup line out of normal tests ([c2a9eaf](https://github.com/mm503/stallhound/commit/c2a9eafeb366bf00de809ce2327c3a8d8e8b4bf8))
* let alt_path name server addresses for the backup line ([eae195f](https://github.com/mm503/stallhound/commit/eae195f2e3c4434a4d650f13a4dcb43b673fd394))
* re-test over the backup line at a reserved server address ([331945a](https://github.com/mm503/stallhound/commit/331945a7d512bef7fbf6bcf34cc561815d22998d))
* run the short-request check over both internet lines ([8af8c37](https://github.com/mm503/stallhound/commit/8af8c376a258b6d9c55f1259ec5ff936f70577b8))
* show which line a backup re-test used ([36bde7d](https://github.com/mm503/stallhound/commit/36bde7d90bf6cedb4c819d01b4f778be97476849))


### Bug Fixes

* count a backup-line re-test only when it was shown to use the other line ([c3287d7](https://github.com/mm503/stallhound/commit/c3287d737252ba9f5ce66fc271f4974456f879f4))
* do not count an unproven backup re-test as a repeat ([8eef28e](https://github.com/mm503/stallhound/commit/8eef28e789c79c4569c89fb8b0d6c35f2943044f))
* do not judge a backup re-test by the main line's speed ([f6df615](https://github.com/mm503/stallhound/commit/f6df615fb3df0f884e5069fca0de6c3d6e41be13))
* keep absent short-request times absent and honour an early refusal ([5494889](https://github.com/mm503/stallhound/commit/5494889f7bd02f7d0e54276742572d70cce0a24b))
* let a backup re-test that counts outweigh a later one that does not ([220f09b](https://github.com/mm503/stallhound/commit/220f09bebb42b72c6b916b761c9403e5bada574b))
* say the router changed lines in --short only when that was seen ([837c55b](https://github.com/mm503/stallhound/commit/837c55bb15860700d519b0de6464b758882e8d73))
* say the router changed lines only when that was seen ([72dfc50](https://github.com/mm503/stallhound/commit/72dfc503b3b655ad51dd0b82146db2e0247c87a5))
* say what a short-request result does and does not show ([f8cb7ff](https://github.com/mm503/stallhound/commit/f8cb7ffd996cf79c55d028c706908d303376ffd3))
* share the connect timeout among a name's addresses ([a27d7e1](https://github.com/mm503/stallhound/commit/a27d7e1c7077ea1213756de83fc651c40b5e4fc5))
* tighten how reserved addresses are configured and reported ([b46549f](https://github.com/mm503/stallhound/commit/b46549ff88958a941485c5c8104b660976a3bbae))

## [0.2.5](https://github.com/mm503/stallhound/compare/v0.2.4...v0.2.5) (2026-12-22)


### Bug Fixes

* say that a clean same-port re-test does not support a per-connection fault ([#26](https://github.com/mm503/stallhound/issues/26)) ([b1b5eb5](https://github.com/mm503/stallhound/commit/b1b5eb5391888b1cb8e43755a5273832b613b40f))

## [0.2.4](https://github.com/mm503/stallhound/compare/v0.2.3...v0.2.4) (2026-12-21)


### Features

* shorter final screen with IPv4 and IPv6 side by side ([1fcdcc7](https://github.com/mm503/stallhound/commit/1fcdcc78d79bcbef6e413778299ca4516abbd388))


### Bug Fixes

* judge uploads against each other and keep one bad connection from reading as an IPv6 fault ([5b98b61](https://github.com/mm503/stallhound/commit/5b98b617c42a45e508a6a40d5dd589efc076e5b1))

## [0.2.3](https://github.com/mm503/stallhound/compare/v0.2.2...v0.2.3) (2026-12-16)


### Features

* bump release ([d993be6](https://github.com/mm503/stallhound/commit/d993be6f5c4a6a1e7ff940eb97ea28307ca8d761))

## [0.2.2](https://github.com/mm503/stallhound/compare/v0.2.1...v0.2.2) (2026-12-16)


### Features

* judge loss by harm, ping the affected server and ask before a doubtful run ([ce08a0c](https://github.com/mm503/stallhound/commit/ce08a0c17baa89ccf9ca12fd00c359ad2308efb9))


### Bug Fixes

* count a stall only over samples that showed no growth ([a18f520](https://github.com/mm503/stallhound/commit/a18f520207f6e1341f976a97b99e58074ad609bb))
* keep setup failures, wrong-size downloads and unrelated follow-ups out of verdicts ([dab6c41](https://github.com/mm503/stallhound/commit/dab6c41fbf49cba455f179efb47e7b920a84bc13))

## [0.2.1](https://github.com/mm503/stallhound/compare/v0.2.0...v0.2.1) (2026-12-16)


### Bug Fixes

* judge self-congestion against a measured line speed and show batch totals ([e5bef32](https://github.com/mm503/stallhound/commit/e5bef327c6ab4bd9d03daab9ab59faef316467d3))

## [0.2.0](https://github.com/mm503/stallhound/compare/v0.1.2...v0.2.0) (2026-12-15)


### ⚠ BREAKING CHANGES

* on-demand configuration with built-in targets
* remove the background agent

### Features

* assess one run instead of tracking episodes ([0eae955](https://github.com/mm503/stallhound/commit/0eae95517b315bf5058d3c4784bf0ef21f83f620))
* capture probe traffic on macOS with BPF, and dump it all for --pcap ([ba6654d](https://github.com/mm503/stallhound/commit/ba6654da25325c52da4775af1800583b64854273))
* detect the default interface and Wi-Fi on Linux and macOS ([a2706c9](https://github.com/mm503/stallhound/commit/a2706c990fda89c13b861f4649f05cba188364fc))
* on-demand configuration with built-in targets ([68ffd27](https://github.com/mm503/stallhound/commit/68ffd278d39a6cd13ff45b094e5306eba4930d1a))
* orchestrate one on-demand run ([079be30](https://github.com/mm503/stallhound/commit/079be30d563bebebf5bfb4da47a1b613b7656436))
* read per-connection TCP statistics on macOS ([fef0ec5](https://github.com/mm503/stallhound/commit/fef0ec547c41b8e84c89422b221956bdc2365bbe))
* render runs live, as plain lines, and as a final screen ([830425e](https://github.com/mm503/stallhound/commit/830425e4567476fb584107eb9e1ec21160517651))
* run pings without root and set Don't Fragment on macOS ([deab4fa](https://github.com/mm503/stallhound/commit/deab4fa16a81a1410a40ef74e2509610e48d6a48))
* stallhound check, targets and version commands ([bf2a704](https://github.com/mm503/stallhound/commit/bf2a704621e01cd277796669fbaea727616ac243))
* tell a watcher about each flow as it opens ([18d5603](https://github.com/mm503/stallhound/commit/18d5603706dfee228b0a6a5196c06572e2270eaf))


### Bug Fixes

* compare against all batches when every batch is loaded ([9085f51](https://github.com/mm503/stallhound/commit/9085f51d6ee0586c56ee91cac43da6a4f2d18c0f))
* count only this series' own replies in the macOS DF ping ([a64f4f4](https://github.com/mm503/stallhound/commit/a64f4f472a9543413bc10b62eed1b01114fc0214))
* detect ping access with a payload pro-bing accepts ([cda51a9](https://github.com/mm503/stallhound/commit/cda51a957f22bf226cb7f55013fa8633a4774b0d))
* drop refused and interrupted results from a run, pace follow-ups ([1363d30](https://github.com/mm503/stallhound/commit/1363d30b83854ee07b180ca99b63ea7b301d8998))
* exit 2 when no batch finished and 130 when stopped by Ctrl-C ([5ef53a6](https://github.com/mm503/stallhound/commit/5ef53a6dde7691bd636f5a2318654f6ec5ccfc2d))
* keep a target whose pre-flight check hit a network error ([c9a6679](https://github.com/mm503/stallhound/commit/c9a6679616c8888f0ff4e3c5a8692c9777de7e66))
* keep unmeasured RTT absent on macOS ([5e9f488](https://github.com/mm503/stallhound/commit/5e9f48846e1f6205432bb8e14c97c1accdb1cc94))
* keep Watch off the terminal, collapse finished batches in live view, tidy edge cases ([ae4cb40](https://github.com/mm503/stallhound/commit/ae4cb40879896b7c6f917f5a5669474aca48959d))
* let a reset connection trigger follow-ups ([ddbd58c](https://github.com/mm503/stallhound/commit/ddbd58c3d439cfbf925c9d3fb86b65ed36c25950))
* let a second Ctrl-C quit at once ([b94198b](https://github.com/mm503/stallhound/commit/b94198b7564031b0cee0f0ab8d16edd1ecfc27e5))
* make --size change a URL's bytes= parameter too ([b58089f](https://github.com/mm503/stallhound/commit/b58089f0a0df7600578bcd83abae626f2d07b90c))
* print -v log lines above the live view instead of through it ([9747aeb](https://github.com/mm503/stallhound/commit/9747aebdd1a11a12dc13f4920ce52d2a499ff5ba))
* refuse negative -n and --size ([afd0a07](https://github.com/mm503/stallhound/commit/afd0a07e20b32672a4af28dd892bbad4b1d143bd))
* report a capture that a read error ended early ([57dbaab](https://github.com/mm503/stallhound/commit/57dbaabaac657bea0c015119d83da0b9e101d51d))
* say a capped verdict was not repeated on the same target ([c6388ea](https://github.com/mm503/stallhound/commit/c6388ea9c3d51f5469a0d58f22fdc82fcb569ac4))
* skip a connect check in a family its host has no address in ([6e53095](https://github.com/mm503/stallhound/commit/6e53095a5a4114d0e8eb6d687504f30612de4133))
* tighten assess repeats, loaded pings and pattern 4 comparison ([ac8c882](https://github.com/mm503/stallhound/commit/ac8c88263caa871bf1068abe516e9972760f4741))
* use raw ICMP with CAP_NET_RAW, end DF series when answered, harden reader ([7033c59](https://github.com/mm503/stallhound/commit/7033c5948e5f2e5e2224d28591f873cf64d3db59))
* wait for the WAN capture before removing its file ([d733bf5](https://github.com/mm503/stallhound/commit/d733bf5a66525b4a32864f7063b5f0297a63a45c))


### Code Refactoring

* remove the background agent ([0e48118](https://github.com/mm503/stallhound/commit/0e48118fd9e712c0d533ec4965a114c84c5bcd3a))

## [0.1.2](https://github.com/mm503/stallhound/compare/v0.1.1...v0.1.2) (2026-12-13)


### Features

* add an ipv6 switch and say when a name has no address in a family ([#13](https://github.com/mm503/stallhound/issues/13)) ([aa11741](https://github.com/mm503/stallhound/commit/aa117417d86946fde7a0fdcb2b969e1d57049ea2))

## [0.1.1](https://github.com/mm503/stallhound/compare/v0.1.0...v0.1.1) (2026-12-12)


### Bug Fixes

* do not count a batch's own congestion as loss; run CI on pull requests ([#12](https://github.com/mm503/stallhound/issues/12)) ([0643423](https://github.com/mm503/stallhound/commit/0643423dcc4dfa21f8b7f2129da66d4dd6ed9cd6))
* stop start-up validation and 429s from hiding or faking faults ([#10](https://github.com/mm503/stallhound/issues/10)) ([82c6753](https://github.com/mm503/stallhound/commit/82c6753170dba720fd73dbfc302313641383abc4))

## 0.1.0 (2026-12-12)


### Continuous Integration

* cut the first release and tag it v0.1.0 ([6592cba](https://github.com/mm503/stallhound/commit/6592cba4cd2d4375792592ac634a057e2c7e762a))
