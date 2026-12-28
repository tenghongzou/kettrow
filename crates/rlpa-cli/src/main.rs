//! rlpa 命令列工具。輸出一律是 JSON（stdout），進度訊息走 stderr。

use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use serde_json::Value;

use rlpa_api::device::{self, DeviceSpec};
use rlpa_api::{Event, Options, Request};
use rlpa_core::{Error, Result};

#[derive(Parser)]
#[command(
    name = "rlpa",
    version,
    about = "SGP.22／SGP.32 eSIM 門號管理工具（LPA／IPA）"
)]
struct Cli {
    /// 連接方式
    #[arg(long, short = 'b', env = "RLPA_BACKEND", value_enum, default_value_t = Backend::Pcsc, global = true)]
    backend: Backend,
    /// PC/SC 讀卡機：索引或名稱關鍵字（預設第一台）
    #[arg(long, short = 'r', env = "RLPA_READER", global = true)]
    reader: Option<String>,
    /// 裝置路徑：AT 模式為序列埠（/dev/ttyUSB2、COM5），QMI/MBIM 模式為 /dev/cdc-wdm0
    #[arg(long, short = 'd', env = "RLPA_DEVICE", global = true)]
    device: Option<String>,
    /// QMI 模式的 SIM 卡槽（從 1 開始）
    #[arg(long, default_value_t = 1, global = true)]
    slot: u8,
    /// 序列埠速率
    #[arg(long, default_value_t = 115200, global = true)]
    baud: u32,
    /// STORE DATA 區塊大小（1–255）
    #[arg(long, default_value_t = rlpa_core::es10::DEFAULT_CHUNK, global = true)]
    chunk: usize,
    /// 額外信任的 CA 憑證（PEM）。內建信任清單已含公開 CA 與 GSMA eSIM CI 根憑證
    #[arg(long, env = "RLPA_CA_FILE", global = true)]
    ca_file: Option<String>,
    /// 不驗證 SM-DP+ 與 eIM 的 TLS 憑證（只在內建 CI 不認得某台伺服器時使用）
    #[arg(long, global = true)]
    insecure_tls: bool,
    /// 在 stderr 印出 APDU/AT 往返（內含 EID、ICCID，分享前請遮蔽）
    #[arg(long, global = true)]
    debug: bool,
    /// JSON 縮排輸出
    #[arg(long, global = true)]
    pretty: bool,
    /// 訊息語言（zh、en…）；預設依系統語系
    #[arg(long, env = "RLPA_LANG", global = true)]
    lang: Option<String>,
    /// 指定 ISD-R AID（十六進位）；預設自動探測 GSMA 標準與 5ber／eSIM.me／Xesim 等已知 AID
    #[arg(long, env = "RLPA_ISD_R_AID", global = true)]
    aid: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum Backend {
    Pcsc,
    At,
    Qmi,
    Mbim,
}

#[derive(Subcommand)]
enum Cmd {
    /// 列出 PC/SC 讀卡機
    Readers,
    /// 晶片資訊
    #[command(subcommand)]
    Chip(ChipCmd),
    /// 門號管理
    #[command(subcommand)]
    Profile(ProfileCmd),
    /// 通知管理
    #[command(subcommand)]
    Notification(NotifCmd),
    /// SGP.32 IoT eSIM：eIM 設定與輪詢
    #[command(subcommand)]
    Iot(IotCmd),
}

#[derive(Subcommand)]
enum IotCmd {
    /// eIM 設定
    #[command(subcommand)]
    Eim(EimCmd),
    /// 向 eIM 取得並執行套件（門號操作、資料回報、下載），直到沒有套件
    Poll {
        /// eIM 位址（預設用晶片上的設定）
        #[arg(long)]
        eim: Option<String>,
        /// 一次最多處理幾個套件
        #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u16).range(1..))]
        max: u16,
        /// 告訴 eIM 晶片狀態有變，請它重新同步
        #[arg(long)]
        notify_state_change: bool,
        #[arg(long)]
        tac: Option<String>,
        /// 啟用新門號後連不上 eIM 時，等幾秒才退回上一個門號（eIM 允許回滾時）
        #[arg(long, value_name = "秒", default_value_t = 300)]
        rollback_timeout: u64,
        /// 連不上 eIM 時不要自動退回上一個門號
        #[arg(long, conflicts_with = "rollback_timeout")]
        no_auto_rollback: bool,
    },
    /// 退回上一個門號（eIM 啟用時允許回滾才可用）
    Rollback {
        #[arg(long)]
        no_refresh: bool,
    },
    /// 設定自動啟用新下載的門號
    AutoEnable {
        /// 關閉自動啟用
        #[arg(long)]
        off: bool,
        /// 只自動啟用這台 SM-DP+ 下載的門號
        #[arg(long)]
        smdp: Option<String>,
    },
    /// 啟用設定為自動啟用的已下載門號
    EnableDd,
}

#[derive(Subcommand)]
enum EimCmd {
    /// 列出晶片上的 eIM
    List,
    /// 設定第一個 eIM（晶片沒有任何 eIM 時才允許）
    Add {
        /// eIM ID
        #[arg(long)]
        id: String,
        /// eIM 位址（FQDN）
        #[arg(long)]
        fqdn: Option<String>,
        /// eIM ID 類型：1=OID、2=FQDN、3=自訂
        #[arg(long)]
        id_type: Option<i64>,
        /// 初始計數器（預設 0）
        #[arg(long)]
        counter: Option<i64>,
        /// 驗證 eUICC 套件簽章的公鑰或憑證（PEM 檔）
        #[arg(long)]
        signing_key: Option<String>,
        /// TLS 信任的公鑰或憑證（PEM 檔）
        #[arg(long)]
        tls_key: Option<String>,
    },
}

#[derive(Subcommand)]
enum ChipCmd {
    /// EID、預設伺服器位址、版本與剩餘空間
    Info,
    /// 設定預設 SM-DP+ 位址（空字串為清除）
    SetDefaultDp { address: String },
}

#[derive(Subcommand)]
enum ProfileCmd {
    /// 列出門號
    List,
    /// 啟用門號（同時會停用目前啟用的門號）
    Enable {
        iccid: String,
        /// 不送 REFRESH 給數據機
        #[arg(long)]
        no_refresh: bool,
        /// 不要自動把通知送回電信商
        #[arg(long)]
        no_notify: bool,
    },
    /// 停用門號
    Disable {
        iccid: String,
        #[arg(long)]
        no_refresh: bool,
        #[arg(long)]
        no_notify: bool,
    },
    /// 刪除門號（無法復原，通常要找電信商重新核發）
    Delete {
        iccid: String,
        /// 確認刪除
        #[arg(long)]
        yes: bool,
        /// 不要自動把刪除通知送回電信商
        #[arg(long)]
        no_notify: bool,
    },
    /// 設定暱稱
    Nickname { iccid: String, nickname: String },
    /// 向 SM-DS 查詢是否有等著下載的門號（電信商推送式開通）
    Discovery {
        /// SM-DS 位址（預設用晶片設定的 rootDsAddress，沒有則 lpa.ds.gsma.com）
        #[arg(long)]
        smds: Option<String>,
        #[arg(long)]
        tac: Option<String>,
    },
    /// 下載門號
    Download {
        /// 啟用碼，例如 LPA:1$smdp.example.com$MATCHING-ID
        #[arg(long, short = 'a', conflicts_with_all = ["smdp", "matching_id"])]
        activation_code: Option<String>,
        /// SM-DP+ 位址（不用啟用碼時）
        #[arg(long, short = 's')]
        smdp: Option<String>,
        /// Matching ID（不用啟用碼時）
        #[arg(long, short = 'm')]
        matching_id: Option<String>,
        /// 確認碼（電信商另外提供時）
        #[arg(long, short = 'c', env = "RLPA_CONFIRMATION_CODE")]
        confirmation_code: Option<String>,
        /// 回報給伺服器的 TAC（8 位數字）
        #[arg(long)]
        tac: Option<String>,
        /// 安裝後不要自動送出安裝結果通知
        #[arg(long)]
        no_notify: bool,
    },
}

#[derive(Subcommand)]
enum NotifCmd {
    /// 列出晶片上待送的通知
    List,
    /// 把通知送回 SM-DP+（不指定序號則全部）
    Process {
        seq: Vec<i64>,
        /// 送出後保留在晶片上（預設會移除）
        #[arg(long)]
        keep: bool,
    },
    /// 不送出，直接從晶片移除通知
    Remove {
        seq: Vec<i64>,
        #[arg(long)]
        yes: bool,
    },
}

fn device_spec(cli: &Cli) -> DeviceSpec {
    DeviceSpec {
        backend: match cli.backend {
            Backend::Pcsc => device::Backend::Pcsc,
            Backend::At => device::Backend::At,
            Backend::Qmi => device::Backend::Qmi,
            Backend::Mbim => device::Backend::Mbim,
        },
        reader: cli.reader.clone(),
        device: cli.device.clone(),
        slot: cli.slot,
        baud: cli.baud,
        debug: cli.debug,
    }
}

fn options(cli: &Cli) -> Result<Options> {
    let extra_ca_pem = match &cli.ca_file {
        Some(p) => Some(std::fs::read_to_string(p).map_err(|e| {
            Error::Invalid(rlpa_core::tr!(
                "讀取 CA 檔 {p} 失敗：{e}",
                "Failed to read CA file {p}: {e}"
            ))
        })?),
        None => None,
    };
    Ok(Options {
        extra_ca_pem,
        insecure_tls: cli.insecure_tls,
        chunk: Some(cli.chunk),
        lang: None,
        aid: cli.aid.clone(),
    })
}

fn read_text(path: &Option<String>) -> Result<Option<String>> {
    path.as_ref()
        .map(|p| {
            std::fs::read_to_string(p).map_err(|e| {
                Error::Invalid(rlpa_core::tr!(
                    "讀取 {p} 失敗：{e}",
                    "Failed to read {p}: {e}"
                ))
            })
        })
        .transpose()
}

/// 把命令列參數轉成共用的 JSON 請求。
fn to_request(cmd: &Cmd) -> Result<Option<Request>> {
    Ok(Some(match cmd {
        Cmd::Readers => return Ok(None),
        Cmd::Iot(i) => match i {
            IotCmd::Eim(EimCmd::List) => Request::IotEimList,
            IotCmd::Eim(EimCmd::Add {
                id,
                fqdn,
                id_type,
                counter,
                signing_key,
                tls_key,
            }) => Request::IotEimAdd {
                eim_id: id.clone(),
                fqdn: fqdn.clone(),
                id_type: *id_type,
                counter: *counter,
                association_token: None,
                signing_key_pem: read_text(signing_key)?,
                tls_key_pem: read_text(tls_key)?,
                protocols: None,
            },
            IotCmd::Poll {
                eim,
                max,
                notify_state_change,
                tac,
                rollback_timeout,
                no_auto_rollback,
            } => Request::IotPoll {
                eim: eim.clone(),
                max: Some(*max as usize),
                notify_state_change: *notify_state_change,
                tac: tac.clone(),
                auto_rollback: !no_auto_rollback,
                rollback_timeout: Some(*rollback_timeout),
            },
            IotCmd::Rollback { no_refresh } => Request::IotRollback {
                refresh: !no_refresh,
            },
            IotCmd::AutoEnable { off, smdp } => Request::IotAutoEnable {
                enable: !off,
                smdp_address: smdp.clone(),
            },
            IotCmd::EnableDd => Request::IotEnableUsingDd,
        },
        Cmd::Chip(ChipCmd::Info) => Request::ChipInfo,
        Cmd::Chip(ChipCmd::SetDefaultDp { address }) => Request::SetDefaultDp {
            address: address.clone(),
        },
        Cmd::Profile(p) => match p {
            ProfileCmd::List => Request::ProfileList,
            ProfileCmd::Enable {
                iccid,
                no_refresh,
                no_notify,
            } => Request::ProfileEnable {
                iccid: iccid.clone(),
                refresh: !no_refresh,
                notify: !no_notify,
            },
            ProfileCmd::Disable {
                iccid,
                no_refresh,
                no_notify,
            } => Request::ProfileDisable {
                iccid: iccid.clone(),
                refresh: !no_refresh,
                notify: !no_notify,
            },
            ProfileCmd::Delete {
                iccid,
                yes,
                no_notify,
            } => Request::ProfileDelete {
                iccid: iccid.clone(),
                confirm: *yes,
                notify: !no_notify,
            },
            ProfileCmd::Nickname { iccid, nickname } => Request::ProfileNickname {
                iccid: iccid.clone(),
                nickname: nickname.clone(),
            },
            ProfileCmd::Download {
                activation_code,
                smdp,
                matching_id,
                confirmation_code,
                tac,
                no_notify,
            } => Request::ProfileDownload {
                activation_code: activation_code.clone(),
                smdp: smdp.clone(),
                matching_id: matching_id.clone(),
                confirmation_code: confirmation_code.clone(),
                tac: tac.clone(),
                notify: !no_notify,
            },
            ProfileCmd::Discovery { smds, tac } => Request::ProfileDiscovery {
                smds: smds.clone(),
                tac: tac.clone(),
            },
        },
        Cmd::Notification(n) => match n {
            NotifCmd::List => Request::NotificationList,
            NotifCmd::Process { seq, keep } => Request::NotificationProcess {
                seq: seq.clone(),
                keep: *keep,
            },
            NotifCmd::Remove { seq, yes } => Request::NotificationRemove {
                seq: seq.clone(),
                confirm: *yes,
            },
        },
    }))
}

fn run(cli: &Cli) -> Result<Value> {
    let Some(req) = to_request(&cli.cmd)? else {
        // readers：不需要開卡
        return Ok(serde_json::to_value(device::list_readers()?).unwrap_or_default());
    };
    let opts = options(cli)?;
    // 參數錯誤時不要先開卡
    rlpa_api::validate(&req).map_err(|e| match e {
        // 共用層說「需要確認」，CLI 對應的是 --yes
        Error::Invalid(m)
            if matches!(
                req,
                Request::ProfileDelete { .. } | Request::NotificationRemove { .. }
            ) && m.contains("confirm") =>
        {
            Error::Invalid(rlpa_core::tr!("{m}，請加 --yes", "{m}; add --yes"))
        }
        e => e,
    })?;
    rlpa_api::execute(
        device::open(&device_spec(cli))?,
        &opts,
        &req,
        &mut |ev| match ev {
            Event::Step { message } => eprintln!("… {message}"),
            Event::Metadata { profile } => {
                let (sp, name, iccid) = (
                    profile["service_provider_name"].as_str().unwrap_or("?"),
                    profile["profile_name"].as_str().unwrap_or("?"),
                    profile["iccid"].as_str().unwrap_or("?"),
                );
                eprintln!(
                    "{}",
                    rlpa_core::tr!(
                        "… 門號：{sp} / {name} / ICCID {iccid}",
                        "… Profile: {sp} / {name} / ICCID {iccid}"
                    )
                )
            }
        },
    )
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let tag = cli
        .lang
        .clone()
        .or_else(sys_locale::get_locale)
        .unwrap_or_default();
    rlpa_core::i18n::set_lang(rlpa_core::i18n::Lang::from_tag(&tag));
    let r = run(&cli);
    let code = if r.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    };
    let out = rlpa_api::envelope(r);
    let s = if cli.pretty {
        serde_json::to_string_pretty(&out)
    } else {
        serde_json::to_string(&out)
    };
    println!("{}", s.unwrap_or_default());
    code
}
