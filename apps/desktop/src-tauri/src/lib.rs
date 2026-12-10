use d2d_core::{
    NodeHandle,
    protocol::{
        config::{IpConfig, NodeConfig, TunnelMode},
        control::NodeSnapshot,
    },
    start_node,
};
use serde::Deserialize;
use tauri::{Emitter, Manager, State};
use tokio::sync::Mutex;

#[derive(Default)]
struct ConnectionState {
    node: Mutex<Option<NodeHandle>>,
}
#[derive(Deserialize)]
struct ConnectRequest {
    relay: String,
    #[serde(default)]
    relays: Vec<String>,
    network: String,
    password: String,
    ip: IpConfig,
    #[serde(default)]
    node_name: String,
    #[serde(default)]
    dev_mode: TunnelMode,
    #[serde(default)]
    bridge_interface: Option<String>,
    #[serde(default)]
    advertise_exit_node: bool,
    #[serde(default)]
    exit_node: Option<String>,
}

#[cfg(target_os = "android")]
async fn stop_android_vpn(app: &tauri::AppHandle) {
    if let Some(plugin) = app.try_state::<AndroidVpn>() {
        if let Err(error) = plugin
            .0
            .run_mobile_plugin_async::<serde_json::Value>("stop", serde_json::json!({}))
            .await
        {
            tracing::warn!(%error, "failed to invoke Android VPN stop");
        }
    }
}

#[tauri::command]
fn default_node_name(app: tauri::AppHandle) -> String {
    let name = hostname::get()
        .ok()
        .and_then(|v| v.into_string().ok())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .or_else(|| std::env::var("HOSTNAME").ok());
    if let Some(name) = name.filter(|v| !v.trim().is_empty() && v != "localhost") {
        return name
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(24)
            .collect();
    }
    if let Ok(data) = app.path().app_data_dir() {
        if let Ok(identity) =
            d2d_core::protocol::crypto::Identity::load_or_create(&data.join("identity.key"))
        {
            return format!("设备-{}", &identity.id.to_string()[..8]);
        }
    }
    "我的设备".into()
}

#[tauri::command]
async fn detect_nat() -> d2d_core::nat::NatReport {
    d2d_core::nat::detect().await
}

#[tauri::command]
async fn connect_network(
    app: tauri::AppHandle,
    state: State<'_, ConnectionState>,
    config: ConnectRequest,
) -> Result<(), String> {
    let mut slot = state.node.lock().await;
    if slot.is_some() {
        return Err("请先断开当前网络".into());
    }
    let data = app.path().app_data_dir().map_err(|e| e.to_string())?;
    let name = if config.node_name.trim().is_empty() {
        default_node_name(app.clone())
    } else {
        config.node_name.trim().to_owned()
    };
    let c = NodeConfig {
        relay: config.relay,
        relays: config.relays,
        network: config.network,
        password: config.password,
        ip: config.ip,
        node_name: name,
        dev_mode: if cfg!(target_os = "android") {
            TunnelMode::Tun
        } else {
            config.dev_mode
        },
        bridge_interface: config.bridge_interface.filter(|s| !s.trim().is_empty()),
        advertise_exit_node: config.advertise_exit_node,
        exit_node: config.exit_node.filter(|s| !s.trim().is_empty()),
        identity_path: Some(data.join("identity.key").to_string_lossy().into_owned()),
        ..Default::default()
    };
    let node = start_node(c).map_err(|e| e.to_string())?;
    let mut status = node.status.clone();
    app.emit("network-status", status.borrow().clone())
        .map_err(|e| e.to_string())?;
    tauri::async_runtime::spawn(async move {
        while status.changed().await.is_ok() {
            let snapshot = status.borrow().clone();
            #[cfg(target_os = "android")]
            if matches!(snapshot.state.as_str(), "disconnected" | "rejected") {
                stop_android_vpn(&app).await;
            }
            let _ = app.emit("network-status", snapshot);
        }
        #[cfg(target_os = "android")]
        stop_android_vpn(&app).await;
    });
    *slot = Some(node);
    Ok(())
}
#[tauri::command]
async fn disconnect_network(
    app: tauri::AppHandle,
    state: State<'_, ConnectionState>,
) -> Result<(), String> {
    let node = state.node.lock().await.take();
    if let Some(node) = node {
        node.stop().await;
    }
    #[cfg(target_os = "android")]
    stop_android_vpn(&app).await;
    let _ = app.emit("network-status", NodeSnapshot::default());
    Ok(())
}
#[tauri::command]
async fn set_turbo_mode(
    state: State<'_, ConnectionState>,
    enabled: bool,
) -> Result<(), String> {
    let slot = state.node.lock().await;
    if let Some(node) = slot.as_ref() {
        node.set_turbo_mode(enabled).await;
    }
    Ok(())
}
#[tauri::command]
async fn get_status(state: State<'_, ConnectionState>) -> Result<NodeSnapshot, String> {
    Ok(state
        .node
        .lock()
        .await
        .as_ref()
        .map(|node| node.status.borrow().clone())
        .unwrap_or_default())
}
#[tauri::command]
async fn export_debug(
    app: tauri::AppHandle,
    state: State<'_, ConnectionState>,
) -> Result<String, String> {
    let slot = state.node.lock().await;
    let node = slot
        .as_ref()
        .ok_or("请先连接网络，或在连接失败后导出本机日志")?;
    let value = node.export_debug().await;
    let name = format!(
        "Dots2Dots-debug-{}.json",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    );
    #[cfg(target_os = "android")]
    let directory = app.path().app_cache_dir().map_err(|e| e.to_string())?;
    #[cfg(not(target_os = "android"))]
    let directory = app
        .path()
        .download_dir()
        .or_else(|_| app.path().app_data_dir())
        .map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
    let path = directory.join(&name);
    std::fs::write(
        &path,
        serde_json::to_vec_pretty(&value).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    #[cfg(target_os = "android")]
    app.state::<AndroidVpn>()
        .0
        .run_mobile_plugin_async::<serde_json::Value>(
            "shareDebug",
            serde_json::json!({"path":path.to_string_lossy()}),
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(path.to_string_lossy().into_owned())
}
#[cfg(target_os = "android")]
struct AndroidVpn(tauri::plugin::PluginHandle<tauri::Wry>);
#[cfg(target_os = "android")]
static ANDROID_APP: std::sync::OnceLock<tauri::AppHandle> = std::sync::OnceLock::new();

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_dots2dots_app_DotsVpnService_nativeOnRevoke(
    _env: jni::JNIEnv<'_>,
    _service: jni::objects::JObject<'_>,
) {
    if let Some(app) = ANDROID_APP.get().cloned() {
        tauri::async_runtime::spawn(async move {
            let state = app.state::<ConnectionState>();
            let node = state.node.lock().await.take();
            if let Some(node) = node {
                node.stop().await;
            }
            let _ = app.emit("network-status", NodeSnapshot::default());
        });
    }
}

#[tauri::command]
async fn prepare_vpn(
    app: tauri::AppHandle,
    state: State<'_, ConnectionState>,
    address: String,
    ip: IpConfig,
    ipv6: Option<String>,
    use_exit_node: Option<bool>,
) -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        #[derive(Deserialize)]
        struct VpnResult {
            fd: i32,
        }
        let (ipv6_addr, ipv6_net, ipv6_prefix) = if let Some(v6) = ipv6
            .as_deref()
            .and_then(|s| s.parse::<std::net::Ipv6Addr>().ok())
        {
            let net = ip
                .ipv6_cidr
                .unwrap_or_else(|| {
                    let seg = v6.segments();
                    d2d_core::protocol::Ipv6Net::new(
                        std::net::Ipv6Addr::new(seg[0], seg[1], seg[2], seg[3], 0, 0, 0, 0),
                        64,
                    )
                    .unwrap()
                });
            (v6.to_string(), net.network().to_string(), net.prefix_len())
        } else {
            (String::new(), String::new(), 0u8)
        };
        let plugin = app.state::<AndroidVpn>();
        let result: VpnResult = plugin
            .0
            .run_mobile_plugin_async(
                "prepare",
                serde_json::json!({
                    "address": address,
                    "cidr": ip.cidr.to_string(),
                    "dns": ip.dns,
                    "mtu": d2d_core::protocol::MTU,
                    "ipv6_address": ipv6_addr,
                    "ipv6_net": ipv6_net,
                    "ipv6_prefix": ipv6_prefix,
                    "use_exit_node": use_exit_node.unwrap_or(false),
                }),
            )
            .await
            .map_err(|e| e.to_string())?;
        let lock = state.node.lock().await;
        let Some(node) = lock.as_ref() else {
            drop(lock);
            stop_android_vpn(&app).await;
            return Err("网络已断开".into());
        };
        if let Err(e) = node.supply_android_fd(result.fd).await {
            drop(lock);
            stop_android_vpn(&app).await;
            return Err(e.to_string());
        }
        Ok(())
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, state, address, ip, ipv6, use_exit_node);
        Err("仅 Android 需要 VPN 系统授权".into())
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "d2d_core=info".into()),
        )
        .try_init();
    let builder = tauri::Builder::default()
        .manage(ConnectionState::default())
        .invoke_handler(tauri::generate_handler![
            connect_network,
            disconnect_network,
            set_turbo_mode,
            get_status,
            export_debug,
            default_node_name,
            detect_nat,
            prepare_vpn
        ]);
    #[cfg(target_os = "android")]
    let builder = builder.plugin(
        tauri::plugin::Builder::<tauri::Wry, ()>::new("vpn")
            .setup(|app, api| {
                let _ = ANDROID_APP.set(app.clone());
                let handle = api.register_android_plugin("dev.dots2dots.app", "VpnPlugin")?;
                app.manage(AndroidVpn(handle));
                Ok(())
            })
            .build(),
    );
    builder
        .build(tauri::generate_context!())
        .expect("application initialization failed")
        .run(|app, event| {
            if let tauri::RunEvent::ExitRequested { .. } = event {
                if let Ok(slot) = app.state::<ConnectionState>().node.try_lock() {
                    if let Some(node) = slot.as_ref() {
                        node.cancel();
                    }
                }
            }
        });
}
