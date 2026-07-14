# Changelog

## 1.0.0 (2026-07-14)


### Features

* add ssh command with in-memory encryption and path safety ([d056029](https://github.com/ItzEmoji/keywarden/commit/d056029477ee433933171bd6aae244d4a96ca2c4))
* bitwarden client with in-memory session and note verification ([5045543](https://github.com/ItzEmoji/keywarden/commit/5045543e758feb16ec56be625998cf266b3688e9))
* git wrapper with temp clones and ephemeral deploy-key auth ([d23edf3](https://github.com/ItzEmoji/keywarden/commit/d23edf35b8ba0641b914e9e6e1b5222bb8df7088))
* hybrid vault routing with rbw reads, bw writes, and e2e coverage ([69b76ba](https://github.com/ItzEmoji/keywarden/commit/69b76ba48a710de0e1650e119fcb72f2aabbda41))
* in-memory age encryption package ([a04afa1](https://github.com/ItzEmoji/keywarden/commit/a04afa1582c3b657ade1518f1467952fd9241244))
* init command with idempotent bootstrap and deploy-key handshake ([efea7cc](https://github.com/ItzEmoji/keywarden/commit/efea7cc9094824c9d235e655ccf634701f1612c0))
* keywarden core ([3e224ba](https://github.com/ItzEmoji/keywarden/commit/3e224ba36a0b98b901096d7d8bc7ffda872f619c))
* list command enumerating encrypted secrets ([167202e](https://github.com/ItzEmoji/keywarden/commit/167202e4ede62ed82c04f089f57b4b0cbaefe680))
* project scaffolding with signal-safe cleanup registry ([67abcd3](https://github.com/ItzEmoji/keywarden/commit/67abcd3693a7b898e25435a9f25f9b145590698d))
* rbw vault backend with sync-retry reads and KEYWARDEN_VAULT override ([af39ff2](https://github.com/ItzEmoji/keywarden/commit/af39ff2f7a652bf665e60401313e6380e17e2ac1))
* rbw-only vault with one login item per repo ([60fdb29](https://github.com/ItzEmoji/keywarden/commit/60fdb29c4faa83251f757a1209ead79797fc2103))
* repository metadata and destination path rules ([6e15ee7](https://github.com/ItzEmoji/keywarden/commit/6e15ee753c09a872d96510811ebf326366a62342))
* select rbw by default, fall back to bw when rbw is absent ([34c990e](https://github.com/ItzEmoji/keywarden/commit/34c990ec80cb0b483a820d1d896ab75256aa459b))
* ssh key generation and agent loading over SSH_AUTH_SOCK ([9d9c4f1](https://github.com/ItzEmoji/keywarden/commit/9d9c4f1696d8ff02c01ea9b45860c3adf53f6ae5))
* status command verifying repo, note, and key consistency ([9d1af17](https://github.com/ItzEmoji/keywarden/commit/9d1af17ba82d64e526e39d2dbbea6c82a391191d))
* use ssh command loading decrypted keys straight into ssh-agent ([1cb5ea6](https://github.com/ItzEmoji/keywarden/commit/1cb5ea64088cf0a6686c36a13665fd7c4b3eb0ac))


### Bug Fixes

* deploy-key access for list, URL normalization, and transparent clone errors ([44828c5](https://github.com/ItzEmoji/keywarden/commit/44828c59cbb8d581b388fb1569505a4b2142dd3a))
