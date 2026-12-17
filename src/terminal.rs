//! Interactive presentation. Product commands validate and apply submitted intent.
use std::{fmt, path::PathBuf, str::FromStr};

use crate::{
    config::{DEFAULT_BIND, InitArgs, RealityMode},
    operations::Protocol,
};

use anyhow::Result;
use terminal_ui_cliclack::{Choice, Locale, PromptSession};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MenuAction {
    Init,
    Status,
    Endpoint,
    Hub,
    Service,
    Doctor,
    Quit,
}

pub(crate) fn main_menu() -> Result<Option<MenuAction>> {
    let locale = locale();
    let mut prompt = session(locale)?;
    let choices = [
        Choice::new(
            MenuAction::Status,
            translate(locale, "Status", "查看状态"),
            "",
        ),
        Choice::new(
            MenuAction::Init,
            translate(locale, "Set up Outpost", "初始化 Outpost"),
            "",
        ),
        Choice::new(
            MenuAction::Endpoint,
            translate(locale, "Endpoints", "代理入口"),
            "",
        ),
        Choice::new(
            MenuAction::Hub,
            translate(locale, "Hub pairings", "Hub 配对"),
            "",
        ),
        Choice::new(
            MenuAction::Service,
            translate(locale, "Background service", "后台服务"),
            "",
        ),
        Choice::new(
            MenuAction::Doctor,
            translate(locale, "Diagnostics", "运行诊断"),
            "",
        ),
        Choice::new(MenuAction::Quit, translate(locale, "Quit", "退出"), ""),
    ];
    Ok(
        submitted(prompt.select("FTL Nav Outpost", &choices, &MenuAction::Status))?
            .filter(|choice| *choice != MenuAction::Quit),
    )
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum HubTask {
    List,
    Join,
    Grant,
    Revoke,
}

pub(crate) fn hub_task() -> Result<Option<HubTask>> {
    let locale = locale();
    let mut prompt = session(locale)?;
    let choices = [
        Choice::new(
            HubTask::List,
            translate(locale, "List relationships", "查看关系"),
            "",
        ),
        Choice::new(
            HubTask::Join,
            translate(locale, "Join using an invitation file", "使用邀请文件配对"),
            "",
        ),
        Choice::new(
            HubTask::Grant,
            translate(locale, "Choose allowed endpoints", "选择授权入口"),
            "",
        ),
        Choice::new(
            HubTask::Revoke,
            translate(locale, "Revoke a relationship", "撤销关系"),
            "",
        ),
    ];
    submitted(prompt.select("Hub", &choices, &HubTask::List))
}

pub(crate) fn service_action() -> Result<Option<ftlnav_ops::command::ServiceAction>> {
    use ftlnav_ops::command::ServiceAction;
    #[derive(Clone, Copy, Eq, PartialEq)]
    enum Task {
        Status,
        Install,
        Start,
        Restart,
        Stop,
    }
    let locale = locale();
    let choices = [
        Choice::new(Task::Status, translate(locale, "Status", "查看状态"), ""),
        Choice::new(
            Task::Install,
            translate(locale, "Install, enable and start", "安装、启用并启动"),
            "",
        ),
        Choice::new(Task::Start, translate(locale, "Start", "启动"), ""),
        Choice::new(Task::Restart, translate(locale, "Restart", "重启"), ""),
        Choice::new(Task::Stop, translate(locale, "Stop", "停止"), ""),
    ];
    let task = submitted(session(locale)?.select("systemd", &choices, &Task::Status))?;
    Ok(task.map(|task| match task {
        Task::Status => ServiceAction::Status,
        Task::Install => ServiceAction::Install {
            enable: true,
            start: true,
        },
        Task::Start => ServiceAction::Start,
        Task::Restart => ServiceAction::Restart,
        Task::Stop => ServiceAction::Stop,
    }))
}

use ftlnav_ops::terminal::choose;
use ftlnav_ops::terminal::{Field, locale, preview_field, read, session, submitted, translate};
pub(crate) use ftlnav_ops::terminal::{
    confirm, input, interactive, secret as read_secret, summary,
};

pub(crate) const SETUP: ftlnav_ops::setup::Prompts = ftlnav_ops::setup::Prompts {
    choose,
    input,
    secret: ftlnav_ops::terminal::secret,
    confirm,
};

#[derive(Debug)]
struct Cancelled;

impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cancelled")
    }
}

impl std::error::Error for Cancelled {}

struct Wizard<'a> {
    prompt: PromptSession,
    locale: Locale,
    sources: &'a serde_json::Value,
}

impl Wizard<'_> {
    fn field(
        &mut self,
        key: &str,
        en: &'static str,
        zh: &'static str,
        default: Option<&str>,
        field: Field,
        required: bool,
    ) -> Result<String> {
        let label = preview_field(self.sources, key, translate(self.locale, en, zh));
        Ok(read(&mut self.prompt, &label, default, required, field)?.ok_or(Cancelled)?)
    }

    fn parse<T: FromStr>(
        &mut self,
        key: &str,
        en: &'static str,
        zh: &'static str,
        default: &str,
        field: Field,
    ) -> Result<T> {
        let answer = self.field(key, en, zh, Some(default), field, true)?;
        answer.parse().map_err(|_| anyhow::anyhow!("invalid {en}"))
    }

    fn protocol_selection(&mut self, current: &[Protocol]) -> Result<Vec<Protocol>> {
        let choices = [
            Choice::new(Protocol::Hysteria2, "Hysteria2", "UDP"),
            Choice::new(Protocol::Reality, "VLESS + REALITY", "TCP"),
        ];
        let label = preview_field(
            self.sources,
            "protocols",
            translate(self.locale, "Proxy protocols", "代理协议"),
        );
        Ok(
            submitted(self.prompt.multiselect(&label, &choices, current, true))?
                .ok_or(Cancelled)?,
        )
    }

    fn replies(&mut self, mut input: InitArgs) -> Result<InitArgs> {
        input.name = Some(self.field(
            "name",
            "Outpost name",
            "Outpost 名称",
            input.name.as_deref(),
            Field::Name,
            true,
        )?);
        input.advertise_host = Some(self.field(
            "advertise_host",
            "Client hostname or IP",
            "客户端连接域名或 IP",
            input.advertise_host.as_deref(),
            Field::Host,
            true,
        )?);
        let mut inferred = Vec::new();
        if input.hysteria.is_some() {
            inferred.push(Protocol::Hysteria2);
        }
        if input.xray.is_some() {
            inferred.push(Protocol::Reality);
        }
        if inferred.is_empty() {
            inferred.push(Protocol::Hysteria2);
        }
        let protocols = self.protocol_selection(input.protocols.as_deref().unwrap_or(&inferred))?;
        let custom_ports = submitted(self.prompt.confirm(
            translate(
                self.locale,
                "Review or change listen and public ports?",
                "查看或修改监听与公网端口？",
            ),
            input.hysteria_bind.is_some()
                || input.xray_bind.is_some()
                || input.hysteria_port.is_some()
                || input.xray_port.is_some(),
        ))?
        .ok_or(Cancelled)?;
        if protocols.contains(&Protocol::Hysteria2) && custom_ports {
            let bind = input.hysteria_bind.map(|bind| bind.to_string());
            input.hysteria_bind = Some(self.parse(
                "hysteria_bind",
                "Hysteria2 UDP bind",
                "Hysteria2 UDP 监听",
                bind.as_deref().unwrap_or(DEFAULT_BIND),
                Field::Bind,
            )?);
            let port = input
                .hysteria_port
                .unwrap_or_else(|| input.hysteria_bind.map_or(18443, |bind| bind.port()));
            input.hysteria_port = Some(self.parse(
                "hysteria_port",
                "Hysteria2 public port",
                "Hysteria2 公网端口",
                &port.to_string(),
                Field::Port,
            )?);
        }
        if protocols.contains(&Protocol::Reality) {
            let modes = [
                Choice::new(
                    RealityMode::External,
                    translate(
                        self.locale,
                        "Authorized external TLS target",
                        "已授权外部 TLS 目标",
                    ),
                    "",
                ),
                Choice::new(
                    RealityMode::Managed,
                    translate(self.locale, "Managed local Beacon", "受管本机 Beacon"),
                    "",
                ),
            ];
            let mode = submitted(self.prompt.select(
                translate(self.locale, "REALITY target mode", "REALITY 目标模式"),
                &modes,
                &input.reality_mode.unwrap_or(RealityMode::External),
            ))?
            .ok_or(Cancelled)?;
            input.reality_mode = Some(mode);
            if mode == RealityMode::External {
                input.reality_target = Some(self.field(
                    "reality_target",
                    "Authorized REALITY TLS target host:port",
                    "已授权 REALITY TLS 目标地址和端口",
                    input.reality_target.as_deref(),
                    Field::Target,
                    true,
                )?);
                input.reality_server_name = Some(self.field(
                    "reality_server_name",
                    "REALITY server name",
                    "REALITY 服务端名称",
                    input.reality_server_name.as_deref(),
                    Field::Host,
                    true,
                )?);
                let authorized = submitted(self.prompt.confirm(
                    translate(
                        self.locale,
                        "Confirm you are authorized to use this independent TLS target?",
                        "确认获准使用此独立 TLS 目标？",
                    ),
                    false,
                ))?;
                if authorized != Some(true) {
                    return Err(Cancelled.into());
                }
                let ca = self.field(
                    "reality_ca",
                    "Optional REALITY CA bundle",
                    "REALITY 私有 CA（选填）",
                    input.reality_ca.as_deref().and_then(|path| path.to_str()),
                    Field::File,
                    false,
                )?;
                input.reality_ca = (!ca.is_empty()).then(|| PathBuf::from(ca));
            } else {
                let host = self.field(
                    "beacon_host",
                    "Managed Beacon hostname and SNI",
                    "受管 Beacon 域名和 SNI",
                    input.beacon_host.as_deref(),
                    Field::Host,
                    true,
                )?;
                input.beacon_host = Some(host.clone());
                input.reality_server_name = Some(host);
                input.reality_target = None;
                input.reality_ca = None;
                input.beacon_port = Some(self.parse(
                    "beacon_port",
                    "Beacon loopback port",
                    "Beacon 回环端口",
                    &input.beacon_port.unwrap_or(28445).to_string(),
                    Field::Port,
                )?);
                if submitted(self.prompt.confirm(
                    translate(
                        self.locale,
                        "Manage this local TLS target and certificate?",
                        "确认管理本机 TLS 目标及其证书？",
                    ),
                    false,
                ))? != Some(true)
                {
                    return Err(Cancelled.into());
                }
            }
            if custom_ports {
                let bind = input.xray_bind.map(|bind| bind.to_string());
                input.xray_bind = Some(self.parse(
                    "xray_bind",
                    "REALITY TCP bind",
                    "REALITY TCP 监听",
                    bind.as_deref().unwrap_or(DEFAULT_BIND),
                    Field::Bind,
                )?);
                let port = input
                    .xray_port
                    .unwrap_or_else(|| input.xray_bind.map_or(18443, |bind| bind.port()));
                input.xray_port = Some(self.parse(
                    "xray_port",
                    "REALITY public port",
                    "REALITY 公网端口",
                    &port.to_string(),
                    Field::Port,
                )?);
            }
        }
        input.protocols = Some(protocols);
        Ok(input)
    }
}

pub(crate) fn wizard(input: InitArgs, sources: &serde_json::Value) -> Result<Option<InitArgs>> {
    let locale = locale();
    let mut wizard = Wizard {
        prompt: session(locale)?,
        locale,
        sources,
    };
    match wizard.replies(input) {
        Ok(input) => Ok(Some(input)),
        Err(error) if error.is::<Cancelled>() => Ok(None),
        Err(error) => Err(error),
    }
}
