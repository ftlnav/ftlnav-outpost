# FTL Nav Outpost · 独立代理节点

[English](README.md)

Outpost 是 Rust 服务，管理自身代理入口、Hub 本地授权和客户端凭据。UDP 使用 Hysteria2，TCP 使用 Xray VLESS + REALITY。Outpost 可独立启动，授权生效后才允许客户端接入。

## 设计入口

- [产品设计概述](docs/design.md)
- [Linux x86_64 安装与运维](docs/install.zh-CN.md)
- [联邦 v1 公共契约](https://github.com/ftlnav/ftlnav-spec/blob/main/docs/federation-v1.md)

## 快速开始

校验并安装 Linux x86_64 候选归档，然后运行 `ftlnav-outpost init`。按需选择 Hysteria2、VLESS+REALITY 或同时启用。每个命名实例独立管理核心、证书和用户服务。与 Hub 配对并授予入口后即可为设备提供代理访问。
初始化时可选择已有授权的外部 REALITY 目标或受管回环 Beacon。用 `endpoint plan` 预览端点变更，用 `status --json` 查看两个核心。可选的 Console 通过带版本的本机只读快照查看服务。

## 许可证

[Apache-2.0](LICENSE)。
