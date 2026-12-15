//! Interactive presentation. Product commands validate and apply submitted intent.
use std::{
    env, fmt,
    io::{self, IsTerminal},
    path::PathBuf,
    str::FromStr,
};

use crate::config::{DEFAULT_BIND, InitArgs};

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Engine {
    Hysteria2,
    Xray,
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

    fn protocol_selection(&mut self) -> Result<Vec<Engine>> {
        let choices = [
            Choice::new(Engine::Hysteria2, "Hysteria2", "UDP"),
            Choice::new(Engine::Xray, "VLESS + REALITY", "TCP"),
        ];
        let label = translate(self.locale, "Proxy protocols", "代理协议");
        Ok(submitted(
            self.prompt
                .multiselect(label, &choices, &[Engine::Hysteria2], true),
        )?
        .ok_or(Cancelled)?)
    }

    fn replies(&mut self) -> Result<InitArgs> {
        let name = self.text("Outpost name", "Outpost 名称", "", true)?;
        let advertise_host = self.text(
            "Client-facing host name or IP address",
            "客户端连接域名或 IP",
            "",
            true,
        )?;
        let engines = self.protocol_selection()?;
        let custom_ports = submitted(self.prompt.confirm(
            translate(
                self.locale,
                "Customize bind and public ports?",
                "自定义监听地址及公网端口？",
            ),
            false,
        ))?
        .ok_or(Cancelled)?;
        let mut input = InitArgs {
            name: Some(name),
            advertise_host: Some(advertise_host.clone()),
            ..InitArgs::default()
        };
        if engines.contains(&Engine::Hysteria2) {
            input.hysteria =
                Some(self.file("Hysteria2 executable", "Hysteria2 可执行文件", "hysteria")?);
            input.tls_cert = Some(self.file("TLS certificate file", "TLS 证书文件", "")?);
            input.tls_key = Some(self.file("TLS key file", "TLS 私钥文件", "")?);
            input.tls_server_name =
                Some(self.text("TLS server name", "TLS 服务端名称", &advertise_host, true)?);
            input.tls_ca = self.optional_file("TLS CA file (optional)", "TLS CA 文件（选填）")?;
            if custom_ports {
                let bind: std::net::SocketAddr =
                    self.parse("Hysteria2 UDP bind", "Hysteria2 UDP 监听", DEFAULT_BIND)?;
                input.hysteria_bind = Some(bind);
                input.hysteria_port = Some(self.parse(
                    "Hysteria2 public port",
                    "Hysteria2 公网端口",
                    &bind.port().to_string(),
                )?);
            }
        }
        if engines.contains(&Engine::Xray) {
            input.xray = Some(self.file("Xray executable", "Xray 可执行文件", "xray")?);
            input.reality_target = Some(self.text(
                "REALITY target host:port",
                "REALITY 目标地址和端口 host:port",
                "",
                true,
            )?);
            input.reality_server_name =
                Some(self.text("REALITY server name", "REALITY 服务端名称", "", true)?);
            input.reality_ca =
                self.optional_file("REALITY CA file (optional)", "REALITY CA 文件（选填）")?;
            if custom_ports {
                let bind: std::net::SocketAddr =
                    self.parse("REALITY TCP bind", "REALITY TCP 监听", DEFAULT_BIND)?;
                input.xray_bind = Some(bind);
                input.xray_port = Some(self.parse(
                    "REALITY public port",
                    "REALITY 公网端口",
                    &bind.port().to_string(),
                )?);
            }
        }
        Ok(input)
    }
}

pub(crate) fn wizard() -> Result<Option<InitArgs>> {
    let locale = locale();
    let mut wizard = Wizard {
        prompt: session(locale)?,
        locale,
    };
    match wizard.replies() {
        Ok(input) => Ok(Some(input)),
        Err(error) if error.is::<Cancelled>() => Ok(None),
        Err(error) => Err(error),
    }
}
