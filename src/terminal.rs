//! Interactive presentation. Product commands validate and apply submitted intent.
use std::{
    env, fmt,
    io::{self, IsTerminal},
    path::PathBuf,
    str::FromStr,
};

use crate::{
    config::{DEFAULT_BIND, InitArgs},
    operations::Protocol,
};

use anyhow::Result;
use terminal_ui_cliclack::{Choice, ColorLevel, Locale, PromptOutcome, PromptSession, PromptTheme};

pub(crate) fn interactive() -> bool {
    let term = env::var("TERM").ok();
    io::stdout().is_terminal()
        && terminal_ui_cliclack::interactive_capable(
            io::stdin().is_terminal(),
            io::stderr().is_terminal(),
            term.as_deref(),
        )
}

fn locale() -> Locale {
    for key in ["FTLNAV_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(value) = env::var(key) {
            let language = value.split(['.', '@']).next().unwrap_or("");
            if let Some(locale) = Locale::parse(language) {
                return locale;
            }
        }
    }
    Locale::EnUs
}

fn session(locale: Locale) -> Result<PromptSession> {
    let color_level = if env::var_os("NO_COLOR").is_some() {
        ColorLevel::None
    } else {
        ColorLevel::Ansi16
    };
    Ok(PromptSession::new(PromptTheme {
        locale,
        color_level,
    })?)
}

fn translate(locale: Locale, english: &'static str, chinese: &'static str) -> &'static str {
    match locale {
        Locale::EnUs => english,
        Locale::ZhCn => chinese,
    }
}

fn submitted<T>(outcome: PromptOutcome<T>) -> Result<Option<T>> {
    match outcome {
        PromptOutcome::Submitted(value) => Ok(Some(value)),
        PromptOutcome::Cancelled => Ok(None),
        PromptOutcome::Error(error) => Err(error.into()),
    }
}

pub(crate) fn confirm(message: &str) -> Result<Option<bool>> {
    let mut session = session(locale())?;
    submitted(session.confirm(message, false))
}

pub(crate) fn read_secret(prompt: &str) -> Result<Option<String>> {
    anyhow::ensure!(interactive(), "hidden input requires a terminal");
    // The caller has returned from its PromptSession before entering here.
    // Use the same backend as the adapter without displaying the input.
    let label = terminal_ui_cliclack::visible_text(prompt, 72);
    submitted(cliclack::password(label).mask(' ').interact().into())
}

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

pub(crate) fn input(label: &str, initial: &str, required: bool) -> Result<Option<String>> {
    submitted(session(locale())?.input(label, initial, required))
}

pub(crate) fn summary(value: &serde_json::Value) {
    if let Some(rows) = value.as_array() {
        if rows.is_empty() {
            println!("{}", translate(locale(), "No entries.", "暂无条目。"));
        }
        for row in rows {
            println!(
                "{}  {}  {}",
                row.get("label")
                    .or_else(|| row.get("origin"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(""),
                row.get("status")
                    .or_else(|| row.get("health"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(""),
                row.get("local_id")
                    .or_else(|| row.get("endpoint_id"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
            );
            if let Some(code) = row
                .get("comparison_code")
                .and_then(serde_json::Value::as_str)
            {
                println!(
                    "{}  {code}",
                    translate(locale(), "Comparison code", "配对比对码")
                );
            }
        }
    } else if let Some(row) = value.as_object() {
        for (key, item) in row {
            if let Some(text) = item.as_str() {
                println!("{key}  {text}");
            } else if item.is_number() || item.is_boolean() {
                println!("{key}  {item}");
            }
        }
        if let Some(endpoints) = row.get("endpoints") {
            summary(endpoints);
        }
        if let Some(configuration) = row.get("configuration") {
            summary(configuration);
        }
    }
}

#[derive(Debug)]
struct Cancelled;

impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cancelled")
    }
}

impl std::error::Error for Cancelled {}

struct Wizard {
    prompt: PromptSession,
    locale: Locale,
}

impl Wizard {
    fn text(
        &mut self,
        en: &'static str,
        zh: &'static str,
        default: &str,
        required: bool,
    ) -> Result<String> {
        let label = translate(self.locale, en, zh);
        Ok(submitted(self.prompt.input(label, default, required))?.ok_or(Cancelled)?)
    }

    fn file(&mut self, en: &'static str, zh: &'static str, default: &str) -> Result<PathBuf> {
        Ok(PathBuf::from(self.text(en, zh, default, true)?))
    }

    fn optional_file(&mut self, en: &'static str, zh: &'static str) -> Result<Option<PathBuf>> {
        let text = self.text(en, zh, "", false)?;
        Ok((!text.is_empty()).then(|| PathBuf::from(text)))
    }

    fn parse<T: FromStr>(
        &mut self,
        en: &'static str,
        zh: &'static str,
        default: &str,
    ) -> Result<T> {
        loop {
            let answer = self.text(en, zh, default, true)?;
            if let Ok(value) = answer.parse() {
                return Ok(value);
            }
            eprintln!(
                "{}",
                translate(self.locale, "Enter a valid value.", "请输入有效值。")
            );
        }
    }

    fn protocol_selection(&mut self) -> Result<Vec<Protocol>> {
        let choices = [
            Choice::new(Protocol::Hysteria2, "Hysteria2", "UDP"),
            Choice::new(Protocol::Reality, "VLESS + REALITY", "TCP"),
        ];
        let label = translate(self.locale, "Proxy protocols", "代理协议");
        Ok(submitted(
            self.prompt
                .multiselect(label, &choices, &[Protocol::Hysteria2], true),
        )?
        .ok_or(Cancelled)?)
    }

    fn replies(&mut self, mut input: InitArgs) -> Result<InitArgs> {
        if input.name.is_none() {
            input.name = Some(self.text("Outpost name", "Outpost 名称", "", true)?);
        }
        if input.advertise_host.is_none() {
            input.advertise_host =
                Some(self.text("Client hostname or IP", "客户端连接域名或 IP", "", true)?);
        }
        let mut inferred = Vec::new();
        if input.hysteria.is_some() {
            inferred.push(Protocol::Hysteria2);
        }
        if input.xray.is_some() {
            inferred.push(Protocol::Reality);
        }
        let protocols = match input.protocols.take() {
            Some(values) => values,
            None if !inferred.is_empty() => inferred,
            None => self.protocol_selection()?,
        };
        let custom_ports = submitted(self.prompt.confirm(
            translate(
                self.locale,
                "Set missing bind or public ports?",
                "设置尚未填写的监听或公网端口？",
            ),
            false,
        ))?
        .ok_or(Cancelled)?;
        if protocols.contains(&Protocol::Hysteria2) {
            if input.hysteria.is_none() {
                input.hysteria = self.optional_file(
                    "Hysteria2 binary (blank downloads the verified release)",
                    "Hysteria2 路径（留空下载已校验版本）",
                )?;
            }
            if input.tls_cert.is_none() {
                input.tls_cert = self.optional_file(
                    "External fullchain (blank uses managed TLS)",
                    "外部 TLS 完整证书链（留空使用受管证书）",
                )?;
            }
            if input.tls_cert.is_some() && input.tls_key.is_none() {
                input.tls_key = Some(self.file("TLS private key", "TLS 私钥路径", "")?);
            }
            if input.tls_cert.is_some() && input.tls_ca.is_none() {
                input.tls_ca =
                    self.optional_file("Optional private CA bundle", "私有 CA 证书链（选填）")?;
            }
            if custom_ports && input.hysteria_bind.is_none() {
                input.hysteria_bind =
                    Some(self.parse("Hysteria2 UDP bind", "Hysteria2 UDP 监听", DEFAULT_BIND)?);
            }
            if custom_ports && input.hysteria_port.is_none() {
                let port = input.hysteria_bind.map_or(18443, |bind| bind.port());
                input.hysteria_port = Some(self.parse(
                    "Hysteria2 public port",
                    "Hysteria2 公网端口",
                    &port.to_string(),
                )?);
            }
        }
        if protocols.contains(&Protocol::Reality) {
            if input.xray.is_none() {
                input.xray = self.optional_file(
                    "Xray binary (blank downloads the verified release)",
                    "Xray 路径（留空下载已校验版本）",
                )?;
            }
            if input.reality_target.is_none() {
                input.reality_target = Some(self.text(
                    "Authorized REALITY TLS target host:port",
                    "已授权 REALITY TLS 目标地址和端口",
                    "",
                    true,
                )?);
            }
            if input.reality_server_name.is_none() {
                input.reality_server_name =
                    Some(self.text("REALITY server name", "REALITY 服务端名称", "", true)?);
            }
            if input.reality_ca.is_none() {
                input.reality_ca =
                    self.optional_file("Optional REALITY CA bundle", "REALITY 私有 CA（选填）")?;
            }
            if custom_ports && input.xray_bind.is_none() {
                input.xray_bind =
                    Some(self.parse("REALITY TCP bind", "REALITY TCP 监听", DEFAULT_BIND)?);
            }
            if custom_ports && input.xray_port.is_none() {
                let port = input.xray_bind.map_or(18443, |bind| bind.port());
                input.xray_port = Some(self.parse(
                    "REALITY public port",
                    "REALITY 公网端口",
                    &port.to_string(),
                )?);
            }
        }
        input.protocols = Some(protocols);
        Ok(input)
    }
}

pub(crate) fn wizard(input: InitArgs) -> Result<Option<InitArgs>> {
    let locale = locale();
    let mut wizard = Wizard {
        prompt: session(locale)?,
        locale,
    };
    match wizard.replies(input) {
        Ok(input) => Ok(Some(input)),
        Err(error) if error.is::<Cancelled>() => Ok(None),
        Err(error) => Err(error),
    }
}
