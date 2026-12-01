# Changelog

## [0.11.0](https://github.com/n0-computer/tokio-rustls-acme/compare/v0.10.0..v0.11.0) - 2026-11-26

### 🐛 Bug Fixes

- Add timeouts, a body limit and safe redirects to ACME requests ([#61](https://github.com/n0-computer/tokio-rustls-acme/issues/61)) - ([851bafa](https://github.com/n0-computer/tokio-rustls-acme/commit/851bafaa5f178eb71d6df5611cf7235b5f1e3fe7))
- Reject certificates that do not match their private key ([#64](https://github.com/n0-computer/tokio-rustls-acme/issues/64)) - ([f7aec92](https://github.com/n0-computer/tokio-rustls-acme/commit/f7aec929b6f95855689201510c5420ddf40f7551))
- Time out stalled TLS handshakes in Incoming and AxumAcceptor ([#59](https://github.com/n0-computer/tokio-rustls-acme/issues/59)) - ([3fc8e29](https://github.com/n0-computer/tokio-rustls-acme/commit/3fc8e29833f1ff542c36635e30158e3ff2392280))
- [**breaking**] Write DirCache files owner-only and atomically ([#60](https://github.com/n0-computer/tokio-rustls-acme/issues/60)) - ([e9ed3ae](https://github.com/n0-computer/tokio-rustls-acme/commit/e9ed3ae9592e42a205204236b977f7dca5b277a4))
- Back off between ACME order rounds ([#62](https://github.com/n0-computer/tokio-rustls-acme/issues/62)) - ([27a2da2](https://github.com/n0-computer/tokio-rustls-acme/commit/27a2da24b35618216ab9fa984b96f6722d520d0a))
- Never overwrite a cached account key ([#63](https://github.com/n0-computer/tokio-rustls-acme/issues/63)) - ([e1a1170](https://github.com/n0-computer/tokio-rustls-acme/commit/e1a117073d87585a2fdb33e6df24a2be5b94a072))

### 🚜 Refactor

- [**breaking**] Mark public types non_exhaustive, hide pre-1.0 dependency types, add docs ([#67](https://github.com/n0-computer/tokio-rustls-acme/issues/67)) - ([ac724f6](https://github.com/n0-computer/tokio-rustls-acme/commit/ac724f6da18de870284f8010427e2d82aa5afb63))
- [**breaking**] Make the low-level ACME client and internal constructors crate-private ([#71](https://github.com/n0-computer/tokio-rustls-acme/issues/71)) - ([1f0bdea](https://github.com/n0-computer/tokio-rustls-acme/commit/1f0bdea4aa58491cd5cf70e779f52149bcb6284d))
- Replace futures with n0-future and log with tracing ([#73](https://github.com/n0-computer/tokio-rustls-acme/issues/73)) - ([095a42d](https://github.com/n0-computer/tokio-rustls-acme/commit/095a42dcb1347e9e2e50befe2cea1b474c1fb29d))

### 🧪 Testing

- Add a scripted ACME server and tls-alpn-01 validation tests ([#58](https://github.com/n0-computer/tokio-rustls-acme/issues/58)) - ([45efd31](https://github.com/n0-computer/tokio-rustls-acme/commit/45efd31316a3ce95e5e6c698ecdc3c3efc4bbdbc))
- Run the Pebble tests with real challenge validation ([#66](https://github.com/n0-computer/tokio-rustls-acme/issues/66)) - ([932d158](https://github.com/n0-computer/tokio-rustls-acme/commit/932d1584426d60b52b8b66f6dc655a6c1b000025))
- Start a Pebble per test on free ports, run CI through cargo make and nextest ([#76](https://github.com/n0-computer/tokio-rustls-acme/issues/76)) - ([40a1a06](https://github.com/n0-computer/tokio-rustls-acme/commit/40a1a067d125a81d5fcfbdadb11370a86ff4b471))

### ⚙️ Miscellaneous Tasks

- Run on self-hosted runners ([#75](https://github.com/n0-computer/tokio-rustls-acme/issues/75)) - ([f200277](https://github.com/n0-computer/tokio-rustls-acme/commit/f20027773df7cfb5837a8063b7919b3605646e05))
- Enable unreachable_pub, missing_docs and more lints ([#77](https://github.com/n0-computer/tokio-rustls-acme/issues/77)) - ([70dfb7c](https://github.com/n0-computer/tokio-rustls-acme/commit/70dfb7c495464bb366411fc5f45a0371f558ef8a))

### Deps

- Raise minimum versions past known advisories ([#65](https://github.com/n0-computer/tokio-rustls-acme/issues/65)) - ([e443aec](https://github.com/n0-computer/tokio-rustls-acme/commit/e443aec39fe6030b7f24582efa2a0ae5b5ab81a3))
- Update the warp example to warp 0.4 ([#74](https://github.com/n0-computer/tokio-rustls-acme/issues/74)) - ([4e428a5](https://github.com/n0-computer/tokio-rustls-acme/commit/4e428a51a89bf1b7389185c824eeef1c68c7c539))
- [**breaking**] Bump axum-server to 0.9 ([#72](https://github.com/n0-computer/tokio-rustls-acme/issues/72)) - ([eeba33b](https://github.com/n0-computer/tokio-rustls-acme/commit/eeba33b26579fe3035cf3ac092b4a600f1cd20a1))

## [0.10.0](https://github.com/n0-computer/tokio-rustls-acme/compare/v0.9.1..v0.10.0) - 2026-11-19

### ⛰️  Features

- [**breaking**] Allow to set the crypto provider ([#42](https://github.com/n0-computer/tokio-rustls-acme/issues/42)) - ([ef5ddb9](https://github.com/n0-computer/tokio-rustls-acme/commit/ef5ddb959bc9636f56e2cd5d58afb26ef426ac6e))

### 🐛 Bug Fixes

- End Incoming when the TCP stream ends ([#53](https://github.com/n0-computer/tokio-rustls-acme/issues/53)) - ([b66e016](https://github.com/n0-computer/tokio-rustls-acme/commit/b66e016b0ad928672ad6722b00678c1801464397))

### ⚙️ Miscellaneous Tasks

- *(secruity)* Hardening + lock files + dependabot cooldown ([#46](https://github.com/n0-computer/tokio-rustls-acme/issues/46)) - ([d8b6358](https://github.com/n0-computer/tokio-rustls-acme/commit/d8b6358bfce6d9fb10c8ca730682254873403368))

### Build

- Move to edition 2024, enable missing tokio features ([#52](https://github.com/n0-computer/tokio-rustls-acme/issues/52)) - ([7ed7929](https://github.com/n0-computer/tokio-rustls-acme/commit/7ed79298508338339f7e162c175eee57a4c78eff))

### Deps

- [**breaking**] Bump deps and add check-external-types CI job ([#45](https://github.com/n0-computer/tokio-rustls-acme/issues/45)) - ([69e0a2a](https://github.com/n0-computer/tokio-rustls-acme/commit/69e0a2a62c47169f3a09da09b7e63fcfb694e506))
- Replace chrono with time ([#57](https://github.com/n0-computer/tokio-rustls-acme/issues/57)) - ([d12a74f](https://github.com/n0-computer/tokio-rustls-acme/commit/d12a74fc46a9061c9ea3d9173adec395a4097b5e))

## [0.9.1](https://github.com/n0-computer/tokio-rustls-acme/compare/v0.9.0..v0.9.1) - 2026-05-07

### 🧪 Testing

- Add integration tests ([#40](https://github.com/n0-computer/tokio-rustls-acme/issues/40)) - ([fd755cd](https://github.com/n0-computer/tokio-rustls-acme/commit/fd755cdf975bf6e673fa9fea4fd516becceb5943))

### Deps

- Bump reqwest ([#43](https://github.com/n0-computer/tokio-rustls-acme/issues/43)) - ([f99d498](https://github.com/n0-computer/tokio-rustls-acme/commit/f99d498900a87e3836e2ae6595d7fa1953f984fd))

## [0.9.0](https://github.com/n0-computer/tokio-rustls-acme/compare/v0.8.0..v0.9.0) - 2026-01-07

### Deps

- Bump axum-server ([#37](https://github.com/n0-computer/tokio-rustls-acme/issues/37)) - ([b2cbe1f](https://github.com/n0-computer/tokio-rustls-acme/commit/b2cbe1f2ee2c05951fdbfe2a6b7897f27e089268))

## [0.8.0](https://github.com/n0-computer/tokio-rustls-acme/compare/v0.7.1..v0.8.0) - 2025-10-21

### ⛰️  Features

- Allow to customize the TLS server configuration ([#26](https://github.com/n0-computer/tokio-rustls-acme/issues/26)) ([#27](https://github.com/n0-computer/tokio-rustls-acme/issues/27)) - ([7602665](https://github.com/n0-computer/tokio-rustls-acme/commit/7602665a8a667d14c120b4fa1bd5938e6b6f4ceb))
- [**breaking**] Support disabling webpki-roots dependency ([#22](https://github.com/n0-computer/tokio-rustls-acme/issues/22)) - ([1cbd5ba](https://github.com/n0-computer/tokio-rustls-acme/commit/1cbd5badaa5eac2d7757f62d5d839c76f2916533))

### ⚙️ Miscellaneous Tasks

- Apply `cargo clippy --fix` ([#28](https://github.com/n0-computer/tokio-rustls-acme/issues/28)) - ([d802a72](https://github.com/n0-computer/tokio-rustls-acme/commit/d802a722dc150d46b1a0f1fcc755408d6ad7276f))
- Enable dependabot - ([e006248](https://github.com/n0-computer/tokio-rustls-acme/commit/e0062488afd941931af85fc712dc5e4ef41fed4e))

## [0.7.1](https://github.com/n0-computer/tokio-rustls-acme/compare/v0.7.0..v0.7.1) - 2025-04-29

### 🧪 Testing

- Update to axum@0.8 ([#25](https://github.com/n0-computer/tokio-rustls-acme/issues/25)) - ([bb141ed](https://github.com/n0-computer/tokio-rustls-acme/commit/bb141edd1ff65ce20aaa212ef85e2fb5d7121946))

## [0.7.0](https://github.com/n0-computer/tokio-rustls-acme/compare/v0.6.0..v0.7.0) - 2025-04-07

### ⛰️  Features

- Add EAB token support ([#24](https://github.com/n0-computer/tokio-rustls-acme/issues/24)) - ([9a5f882](https://github.com/n0-computer/tokio-rustls-acme/commit/9a5f882bd483a61948fbb8f12dc44fd9d148b66c))

### ⚙️ Miscellaneous Tasks

- Add project tracking ([#21](https://github.com/n0-computer/tokio-rustls-acme/issues/21)) - ([29789e3](https://github.com/n0-computer/tokio-rustls-acme/commit/29789e32bdd6793c720405ca6cbed240df563f4e))
- Remove individual repo project tracking ([#23](https://github.com/n0-computer/tokio-rustls-acme/issues/23)) - ([cbed628](https://github.com/n0-computer/tokio-rustls-acme/commit/cbed6281aa2d44cade89b9f99f99434db9b7b842))
- Fix clippy - ([782d5fa](https://github.com/n0-computer/tokio-rustls-acme/commit/782d5fa3d4768785ce311dc3207bc29c1ad2b69f))

## [0.6.0](https://github.com/n0-computer/tokio-rustls-acme/compare/v0.5.0..v0.6.0) - 2024-11-27

### 🐛 Bug Fixes

- Remove unneeded display restrictions ([#19](https://github.com/n0-computer/tokio-rustls-acme/issues/19)) - ([05f23ec](https://github.com/n0-computer/tokio-rustls-acme/commit/05f23ec8eaaf1cf7e5d3735c0db3517e7f27f151))

## [0.5.0](https://github.com/n0-computer/tokio-rustls-acme/compare/v0.4.0..v0.5.0) - 2024-11-18

### ⚙️ Miscellaneous Tasks

- Prune some deps ([#15](https://github.com/n0-computer/tokio-rustls-acme/issues/15)) - ([dc814fc](https://github.com/n0-computer/tokio-rustls-acme/commit/dc814fc3fc538d5dfd54a3c7198dda3bd6ef4970))
- Drop unused dep ([#16](https://github.com/n0-computer/tokio-rustls-acme/issues/16)) - ([1f4c446](https://github.com/n0-computer/tokio-rustls-acme/commit/1f4c44661c7f7681dd459ef329ebaf72505bd553))

## [0.4.0](https://github.com/n0-computer/tokio-rustls-acme/compare/v0.3.0..v0.4.0) - 2024-08-12

### 🐛 Bug Fixes

- Pass the correct `Any` type to `use_preconfigured_tls` - ([a24232c](https://github.com/n0-computer/tokio-rustls-acme/commit/a24232ce8e42f785364052895440c779abca8b81))

### 📚 Documentation

- Update README and crate docs about `ring` usage - ([097aeeb](https://github.com/n0-computer/tokio-rustls-acme/commit/097aeebdbcdd5eb2c7f919412f46414e07cfc15d))

### ⚙️ Miscellaneous Tasks

- Run `cargo fmt --all` - ([463902f](https://github.com/n0-computer/tokio-rustls-acme/commit/463902fe113bfb982ddeb965fdf90aa43a3d1e38))
- Avoid depending on `aws-lc-rs` accidentally - ([bd439a6](https://github.com/n0-computer/tokio-rustls-acme/commit/bd439a6b377ef4fee300d1f7bf7de7835231d1de))
- Avoid depending on time version `0.1.0` - ([c5e3751](https://github.com/n0-computer/tokio-rustls-acme/commit/c5e3751851b2d2e6175164b2f9eacd9816ced04e))
- Try to fix `minimal build` with forcing a newer transitive `time` dep - ([08470a7](https://github.com/n0-computer/tokio-rustls-acme/commit/08470a7cd3140cff907ed13991e76e115c6e31f1))

## [0.3.0](https://github.com/n0-computer/tokio-rustls-acme/compare/v0.2.0..v0.3.0) - 2024-04-10

### ⚙️ Miscellaneous Tasks

- *(ci)* Use a non-deprecated action - ([1941293](https://github.com/n0-computer/tokio-rustls-acme/commit/1941293f732e6e799d8bc05f1293e6ba3c477a5a))

### Deps

- Update axum and axum-server - ([6d039cc](https://github.com/n0-computer/tokio-rustls-acme/commit/6d039cc9f0eaa7d5cc9af1eb1b975bba28fd0b77))

## [0.2.0](https://github.com/n0-computer/tokio-rustls-acme/compare/v0.1.2..v0.2.0) - 2023-08-22

### 🐛 Bug Fixes

- Do not use deprecated method - ([2e0e0ec](https://github.com/n0-computer/tokio-rustls-acme/commit/2e0e0ec1b3f334cc5f6f3e946cd88620e388d67c))

### ⚙️ Miscellaneous Tasks

- Release v0.2.0 - ([7480fd2](https://github.com/n0-computer/tokio-rustls-acme/commit/7480fd287c187c72b21ad7d21bf829af4334e320))

### Deps

- Update webpki-roots - ([b900cae](https://github.com/n0-computer/tokio-rustls-acme/commit/b900cae08e15955eb4326a6b5d3c1f2b30b15cdf))

## [0.1.1](https://github.com/n0-computer/tokio-rustls-acme/compare/v0.1.0..v0.1.1) - 2023-06-13

### 🐛 Bug Fixes

- Reqwest https config - ([0570176](https://github.com/n0-computer/tokio-rustls-acme/commit/0570176cc7cff420f9129e5c4f6fbd1754a3ebbd))
- Remove unused dep - ([d037d66](https://github.com/n0-computer/tokio-rustls-acme/commit/d037d669fe5aec7e0d33fcbb9ffd52fad728e944))

## [0.1.0] - 2023-05-22

### ⛰️  Features

- Update dependencies - ([6277157](https://github.com/n0-computer/tokio-rustls-acme/commit/627715710882dacfee326d1b0a0419f7f7035bfa))


