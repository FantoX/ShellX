//! Remembers which network interface reached a server on the local network, and
//! tries it first next time. The operating system's route is always the fallback.
use crate::{Result, js, vault};
use serde_json::{Value, json};
use std::{net::IpAddr, time::Duration};
use tokio::net::{TcpSocket, TcpStream, lookup_host};

pub struct Attempt {
    pub local: Option<IpAddr>,
    pub label: String,
    pub description: String,
}

pub fn interfaces() -> Value {
    use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
    let mut list = vec![];
    for interface in NetworkInterface::show().unwrap_or_default() {
        for address in &interface.addr {
            let (ip, mask, family) = match address {
                Addr::V4(v) => (
                    IpAddr::V4(v.ip),
                    v.netmask.map(|m| u32::from(m).leading_ones()),
                    "IPv4",
                ),
                Addr::V6(v) => (
                    IpAddr::V6(v.ip),
                    v.netmask.map(|m| u128::from(m).leading_ones()),
                    "IPv6",
                ),
            };
            let mut item = json!({
                "name": interface.name, "address": ip.to_string(), "family": family,
                "internal": ip.is_loopback()
            });
            if let Some(prefix) = mask {
                item["cidr"] = json!(format!("{ip}/{prefix}"));
                item["prefixLength"] = json!(prefix);
            }
            if let Some(mac) = &interface.mac_addr {
                item["mac"] = json!(mac.to_ascii_lowercase());
            }
            list.push(item);
        }
    }
    Value::Array(list)
}

pub fn attempts(profile: &Value) -> Vec<Attempt> {
    let fallback = || Attempt {
        local: None,
        label: "OS default route".into(),
        description: "Trying OS default route".into(),
    };
    if profile["networkRoute"]["kind"] != "lan" {
        return vec![fallback()];
    }
    let input = json!({"host": profile["host"], "networkRoute": profile["networkRoute"]});
    let planned =
        shellx_network_route::build_network_route_attempts_for_interfaces(input, interfaces())
            .unwrap_or_default();
    let mut list: Vec<Attempt> = planned
        .iter()
        .filter_map(|attempt| {
            Some(Attempt {
                local: Some(attempt["localAddress"].as_str()?.parse().ok()?),
                label: attempt["label"].as_str()?.into(),
                description: shellx_network_route::describe_network_attempt(attempt).ok()?,
            })
        })
        .collect();
    list.push(fallback());
    list
}

/// Describes the connection that just succeeded, in the form the vault stores.
pub fn detect(profile: &Value, socket: &TcpStream) -> Option<Value> {
    let (local, remote) = (socket.local_addr().ok()?, socket.peer_addr().ok()?);
    let route = shellx_network_route_detect::detect_network_route(
        &json!({"host": profile["host"], "port": profile["port"]}),
        &interfaces(),
        &json!({"localAddress": local.ip().to_string(), "localPort": local.port(),
            "remoteAddress": remote.ip().to_string(), "remotePort": remote.port()}),
        &js::undefined(),
        &json!(js::now()),
    )
    .ok()?;
    let route = js::plain(route);
    vault::valid_route(&route).then_some(route)
}

pub async fn dial(
    host: &str,
    port: u16,
    local: Option<IpAddr>,
    limit: Duration,
) -> Result<TcpStream> {
    let work = async {
        let mut last = None;
        for address in lookup_host((host, port)).await? {
            if local.is_some_and(|ip| ip.is_ipv4() != address.is_ipv4()) {
                continue;
            }
            let socket = if address.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            if let Some(ip) = local {
                socket.bind((ip, 0).into())?;
            }
            match socket.connect(address).await {
                Ok(stream) => {
                    // Without this, single keystrokes can wait for earlier ones.
                    stream.set_nodelay(true)?;
                    return Ok(stream);
                }
                Err(e) => last = Some(e),
            }
        }
        Result::Err(match last {
            Some(e) => format!("Unable to connect to {host}:{port}: {e}").into(),
            None => format!("Unable to connect to {host}:{port}: no usable address").into(),
        })
    };
    tokio::time::timeout(limit, work)
        .await
        .map_err(|_| format!("Connecting to {host}:{port} timed out"))?
}

/// How long a remote desktop may stay without any sign of the server.
const SILENCE: Duration = Duration::from_secs(40);

/// Lets the system ask the server for a sign of life while nothing is sent, and
/// close the connection when none comes. The protocols of remote desktops have no
/// such question, so a lost network would leave a still picture that looks alive.
pub fn watch(socket: &TcpStream) -> std::io::Result<()> {
    let probes = socket2::TcpKeepalive::new()
        .with_time(SILENCE / 2)
        .with_interval(SILENCE / 8)
        .with_retries(4);
    let socket = socket2::SockRef::from(socket);
    socket.set_tcp_keepalive(&probes)?;
    // Linux would repeat keys and mouse movements for a quarter of an hour.
    #[cfg(target_os = "linux")]
    socket.set_tcp_user_timeout(Some(SILENCE))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_lan_route_comes_first_and_falls_back() {
        let list = interfaces();
        let Some(iface) = list.as_array().unwrap().iter().find(|i| {
            i["family"] == "IPv4" && i["internal"] == false && i["prefixLength"].as_u64() < Some(31)
        }) else {
            return; // This machine has no usable network.
        };
        let mut profile = json!({"host": iface["address"], "port": 22, "networkRoute": {
            "kind": "lan", "host": iface["address"], "remoteAddress": iface["address"],
            "remotePort": 22, "localAddress": iface["address"], "detectedAt": "x"}});
        let planned = attempts(&profile);
        assert_eq!(planned.len(), 2);
        assert_eq!(planned[0].local.unwrap().to_string(), iface["address"]);
        assert!(planned[0].description.contains("stored LAN route"));
        assert!(planned[1].local.is_none());
        profile["networkRoute"]["kind"] = json!("default");
        assert_eq!(attempts(&profile).len(), 1);
    }

    #[tokio::test]
    async fn detected_route_is_storable() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let stream = dial("127.0.0.1", port, None, Duration::from_secs(5))
            .await
            .unwrap();
        let route = detect(&json!({"host": "127.0.0.1", "port": port}), &stream).unwrap();
        assert_eq!(route["remotePort"], port);
        assert_eq!(route["localAddress"], "127.0.0.1");
        assert!(!route.to_string().contains("$undefined"), "{route}");
    }

    #[tokio::test]
    async fn a_silent_server_is_noticed() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let stream = TcpStream::connect(address).await.unwrap();
        watch(&stream).unwrap();
        let socket = socket2::SockRef::from(&stream);
        assert!(socket.keepalive().unwrap());
        #[cfg(target_os = "linux")]
        assert_eq!(socket.tcp_user_timeout().unwrap(), Some(SILENCE));
    }
}
