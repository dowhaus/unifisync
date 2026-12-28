# Changelog

## [0.8.1](https://github.com/dowhaus/unifisync/compare/v0.8.0...v0.8.1) (2026-12-28)


### Bug Fixes

* **rsyslogd:** omit empty fields on PUT and support this_controller flags ([#34](https://github.com/dowhaus/unifisync/issues/34)) ([57c0969](https://github.com/dowhaus/unifisync/commit/57c0969f541b42066e3f19cc760f70ee12c098af))

## [0.8.0](https://github.com/dowhaus/unifisync/compare/v0.7.2...v0.8.0) (2026-12-27)


### Features

* **protect:** allow optional unadopted cameras ([#32](https://github.com/dowhaus/unifisync/issues/32)) ([70f0706](https://github.com/dowhaus/unifisync/commit/70f0706513813eb7067806ac29bfdf4dfbe62030))

## [0.7.2](https://github.com/dowhaus/unifisync/compare/v0.7.1...v0.7.2) (2026-12-22)


### Bug Fixes

* **firewall:** reorder firewall policies via batch-reorder endpoint ([#30](https://github.com/dowhaus/unifisync/issues/30)) ([a43f5b4](https://github.com/dowhaus/unifisync/commit/a43f5b46bd26fc66d4f70cccfb79eb48c193d436))

## [0.7.1](https://github.com/dowhaus/unifisync/compare/v0.7.0...v0.7.1) (2026-12-20)


### Bug Fixes

* **cli:** route go-unifi client logs through apprun logger ([#28](https://github.com/dowhaus/unifisync/issues/28)) ([5f7fb4f](https://github.com/dowhaus/unifisync/commit/5f7fb4fc6b9cac2fc52464b7df1b913a449de5f0))

## [0.7.0](https://github.com/dowhaus/unifisync/compare/v0.6.1...v0.7.0) (2026-12-19)


### Features

* **syncer:** add tagged_vlan_mgmt and allowed_networks for switch ports ([#26](https://github.com/dowhaus/unifisync/issues/26)) ([3eac5c2](https://github.com/dowhaus/unifisync/commit/3eac5c26c542f01a82dfea9fb7a4b6ff6dcf8e54))

## [0.6.1](https://github.com/dowhaus/unifisync/compare/v0.6.0...v0.6.1) (2026-12-13)


### Bug Fixes

* **firewall:** default firewall_policy schedule.mode to ALWAYS ([#24](https://github.com/dowhaus/unifisync/issues/24)) ([7b1009e](https://github.com/dowhaus/unifisync/commit/7b1009e3fb85318cc6c432e2815d75eea744b3c3))

## [0.6.0](https://github.com/dowhaus/unifisync/compare/v0.5.0...v0.6.0) (2026-12-13)


### Features

* **qos:** add Policy Engine qos_rules support ([#22](https://github.com/dowhaus/unifisync/issues/22)) ([50c366d](https://github.com/dowhaus/unifisync/commit/50c366d14dd75d36481b71043e2b181530c84b9f))

## [0.5.0](https://github.com/dowhaus/unifisync/compare/v0.4.0...v0.5.0) (2026-12-13)


### Features

* **cli:** configure apprun SMTP summary mailer from config ([#20](https://github.com/dowhaus/unifisync/issues/20)) ([a897284](https://github.com/dowhaus/unifisync/commit/a897284a102b1083f3c1069da67c4de0f541790c))

## [0.4.0](https://github.com/dowhaus/unifisync/compare/v0.3.2...v0.4.0) (2026-12-12)


### Features

* **qos:** add user_groups and v2 traffic_rules bandwidth limits ([#18](https://github.com/dowhaus/unifisync/issues/18)) ([d731f3f](https://github.com/dowhaus/unifisync/commit/d731f3f555c2cb65825ea29239ebea9d0f797bb9))


### Bug Fixes

* **device:** send minimal device patch via Put and log debug payload ([#17](https://github.com/dowhaus/unifisync/issues/17)) ([7e81c57](https://github.com/dowhaus/unifisync/commit/7e81c5730b9f5dd1c163bae336a9e582ccb482cc))

## [0.3.2](https://github.com/dowhaus/unifisync/compare/v0.3.1...v0.3.2) (2026-12-12)


### Bug Fixes

* **device:** send minimal writable fields on UpdateDevice ([#15](https://github.com/dowhaus/unifisync/issues/15)) ([47c3a29](https://github.com/dowhaus/unifisync/commit/47c3a299d027c5f8803919baeaa1be6e56d7dbaf))

## [0.3.1](https://github.com/dowhaus/unifisync/compare/v0.3.0...v0.3.1) (2026-12-12)


### Bug Fixes

* **deps:** update module github.com/dowhaus/apprun to v0.7.2 ([#14](https://github.com/dowhaus/unifisync/issues/14)) ([eaa9068](https://github.com/dowhaus/unifisync/commit/eaa9068d05e4d66c7612bc45cd3c7cfdd11c91ce))
* **protect:** normalize live MAC addresses before matching ([#12](https://github.com/dowhaus/unifisync/issues/12)) ([bd496cf](https://github.com/dowhaus/unifisync/commit/bd496cf4d1ca48b3e34f33a8beb8fe3fecc44cf6))

## [0.3.0](https://github.com/dowhaus/unifisync/compare/v0.2.0...v0.3.0) (2026-12-11)


### Features

* **firewall:** derive policy index from YAML order and sort drift output ([#5](https://github.com/dowhaus/unifisync/issues/5)) ([6dc330d](https://github.com/dowhaus/unifisync/commit/6dc330d70f0e21b687fd739a06e3ebb40a3ea093))


### Bug Fixes

* **config:** load default config, guard deletes, and email unmanaged drift ([#9](https://github.com/dowhaus/unifisync/issues/9)) ([f356500](https://github.com/dowhaus/unifisync/commit/f35650022b3e01efef205f58d69374523fea6dad))
* **deps:** update module github.com/dowhaus/appconf to v0.1.2 ([#10](https://github.com/dowhaus/unifisync/issues/10)) ([73b3ffd](https://github.com/dowhaus/unifisync/commit/73b3ffdc834381bec8c1fdf6f33da8bff2d7c79b))
* **deps:** update module github.com/dowhaus/apprun to v0.7.0 ([#7](https://github.com/dowhaus/unifisync/issues/7)) ([915b539](https://github.com/dowhaus/unifisync/commit/915b539a91ee6e66ee164ddabda19c87d5116ea6))
* **deps:** update module github.com/dowhaus/apprun to v0.7.1 ([#11](https://github.com/dowhaus/unifisync/issues/11)) ([737646c](https://github.com/dowhaus/unifisync/commit/737646cf29ba1cc468e9f27f132e7018ca3f4f46))
* **lint:** handle errors explicitly without blank assignments ([#8](https://github.com/dowhaus/unifisync/issues/8)) ([e10c611](https://github.com/dowhaus/unifisync/commit/e10c611640fe82cc3dfdf5677d1d0a11fa15036f))

## [0.2.0](https://github.com/dowhaus/unifisync/compare/v0.1.0...v0.2.0) (2026-12-10)


### Features

* add port profiles, devices, site settings, and Protect sync ([#3](https://github.com/dowhaus/unifisync/issues/3)) ([1cc46f4](https://github.com/dowhaus/unifisync/commit/1cc46f4246eeb39d6067a270068f91a92139b38d))

## 0.1.0 (2026-12-09)


### Features

* add unifisync CLI for declarative UniFi Network sync ([d1c75c0](https://github.com/dowhaus/unifisync/commit/d1c75c0bd6436c0dc914949747cde21000fa5a74))
