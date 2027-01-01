//! New devices on the home network, from the addresses this machine has
//! already exchanged packets with (`/proc/net/arp`). Nothing is ever sent, so
//! a device shows up once it and this host have talked, not before.
//!
//! Every network has its own list, told apart by its router: a laptop on a
//! café's Wi-Fi must not report every guest as an intruder at home.

use crate::alerts::{NewAlert, Severity, Store};
use crate::jsonfile::JsonFile;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

/// On a network it hasn't seen before, everything is new. Devices that show
/// up this soon after the first one, in seconds, are taken as known.
const LEARN_SECS: u64 = 3600;
/// Most devices remembered per network. Hardware addresses can be made up.
const MAX_DEVICES: usize = 1000;
/// Most devices listed in one alert.
const MAX_LISTED: usize = 5;
const POLL: Duration = Duration::from_secs(30);

/// One device on one network.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Device {
    /// The hardware address of the network's router.
    pub network: String,
    pub mac: String,
    /// Its address when it was last seen.
    pub ip: String,
    pub first_seen: u64,
}

/// A device that is there right now.
#[derive(Clone, Debug, PartialEq)]
struct Sighting {
    ip: String,
    mac: String,
}

/// The network this host reaches the internet through.
struct Network {
    /// The hardware address of its router.
    id: String,
    devices: Vec<Sighting>,
}

/// Read the kernel's tables: `/proc/net/arp` and `/proc/net/route`. `None`
/// without a router that has answered, such as when offline.
fn network(arp: &str, routes: &str) -> Option<Network> {
    let (interface, router) = default_route(routes)?;
    let devices: Vec<Sighting> = arp
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let (ip, _type, flags) = (words.next()?, words.next()?, words.next()?);
            let (mac, _mask, on) = (words.next()?, words.next()?, words.next()?);
            let flags = u32::from_str_radix(flags.strip_prefix("0x")?, 16).ok()?;
            // 2 is ATF_COM: it really answered.
            (flags & 2 != 0 && on == interface).then(|| Sighting {
                ip: ip.into(),
                mac: mac.to_ascii_lowercase(),
            })
        })
        .collect();
    let id = devices.iter().find(|d| d.ip == router)?.mac.clone();
    Some(Network { id, devices })
}

/// The interface and router that traffic for the internet uses.
fn default_route(routes: &str) -> Option<(String, String)> {
    let all = routes.lines().skip(1).filter_map(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        let (destination, gateway) = (*words.get(1)?, *words.get(2)?);
        let metric: u32 = words.get(6)?.parse().ok()?;
        let mask = *words.get(7)?;
        // The kernel prints the address as a number in its own byte order.
        let gateway = u32::from_str_radix(gateway, 16).ok()?;
        let is_default = destination == "00000000" && mask == "00000000" && gateway != 0;
        let router = Ipv4Addr::from(gateway.to_ne_bytes()).to_string();
        is_default.then(|| (metric, words[0].to_string(), router))
    });
    let (_, interface, router) = all.min_by_key(|(metric, ..)| *metric)?;
    Some((interface, router))
}

/// Remember who is there. Returns the devices worth an alert.
fn observe(known: &JsonFile<Device>, net: &Network, now: u64) -> Vec<Sighting> {
    let mut records = known.lock();
    let here = |d: &&Device| d.network == net.id;
    let started = records.list.iter().filter(here).map(|d| d.first_seen).min();
    let learning = started.is_none_or(|at| now < at.saturating_add(LEARN_SECS));
    let mut count = records.list.iter().filter(here).count();

    let (mut new, mut changed) = (vec![], false);
    for seen in &net.devices {
        let old = records
            .list
            .iter_mut()
            .find(|d| d.network == net.id && d.mac == seen.mac);
        if let Some(old) = old {
            if old.ip != seen.ip {
                old.ip = seen.ip.clone();
                changed = true;
            }
            continue;
        }
        if count >= MAX_DEVICES {
            continue;
        }
        count += 1;
        changed = true;
        records.list.push(Device {
            network: net.id.clone(),
            mac: seen.mac.clone(),
            ip: seen.ip.clone(),
            first_seen: now,
        });
        if !learning {
            new.push(seen.clone());
        }
    }
    if changed && let Err(e) = known.save(&mut records) {
        eprintln!("[nightwatchd] can't save the known devices: {e}");
    }
    new
}

/// Phones and laptops make up an address per network, and mark it as such.
fn is_made_up(mac: &str) -> bool {
    let first = mac.get(..2).and_then(|b| u8::from_str_radix(b, 16).ok());
    first.is_some_and(|b| b & 2 != 0)
}

fn alert(new: &[Sighting]) -> Option<NewAlert<'static>> {
    let first = new.first()?;
    let title = match new.len() {
        1 => "New device on your network".to_string(),
        n => format!("{n} new devices on your network"),
    };
    let describe = |d: &Sighting| {
        let hint = match is_made_up(&d.mac) {
            true => ", a private address, as phones and laptops use",
            false => "",
        };
        format!("{} ({}){hint}", d.ip, d.mac)
    };
    let mut lines: Vec<String> = new.iter().take(MAX_LISTED).map(describe).collect();
    if new.len() > MAX_LISTED {
        lines.push(format!("… and {} more", new.len() - MAX_LISTED));
    }
    Some(NewAlert {
        source: "network",
        severity: Severity::Warn,
        key: format!("device:{}", first.mac),
        title,
        body: lines.join("\n"),
        subject: first.ip.clone(),
    })
}

pub async fn watch(store: Arc<Store>, known: JsonFile<Device>) {
    loop {
        let read = |path| std::fs::read_to_string(path).unwrap_or_default();
        if let Some(net) = network(&read("/proc/net/arp"), &read("/proc/net/route")) {
            let new = observe(&known, &net, crate::tokens::now());
            if let Some(alert) = alert(&new) {
                store.raise(alert);
            }
        }
        tokio::time::sleep(POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARP: &str = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.88.5     0x1         0x2         02:00:00:00:00:05     *        enp5s0
192.168.88.1     0x1         0x2         02:00:00:00:00:01     *        enp5s0
192.168.88.77    0x1         0x0         00:00:00:00:00:00     *        enp5s0
172.17.0.2       0x1         0x2         02:42:ac:11:00:02     *        docker0
";
    const ROUTE: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
enp5s0\t00000000\t0158A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
enp5s0\t0058A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";

    fn sighting(ip: &str, mac: &str) -> Sighting {
        Sighting {
            ip: ip.into(),
            mac: mac.into(),
        }
    }

    fn home() -> Network {
        network(ARP, ROUTE).unwrap()
    }

    #[test]
    fn only_devices_that_answered_on_the_home_network_count() {
        let net = home();
        assert_eq!(net.id, "02:00:00:00:00:01");
        // Not the one that never answered, nor a container.
        assert_eq!(
            net.devices,
            [
                sighting("192.168.88.5", "02:00:00:00:00:05"),
                sighting("192.168.88.1", "02:00:00:00:00:01"),
            ]
        );
    }

    #[test]
    fn without_a_known_router_there_is_no_network() {
        assert!(network(ARP, "").is_none());
        assert!(network("", ROUTE).is_none());
        // The router is known but hasn't answered.
        let silent = ARP.replace(
            "0x2         02:00:00:00:00:01",
            "0x0         00:00:00:00:00:00",
        );
        assert!(network(&silent, ROUTE).is_none());
    }

    #[test]
    fn the_first_hour_on_a_network_is_silent() {
        let known = JsonFile::memory();
        assert!(observe(&known, &home(), 1000).is_empty());
        // Someone who was asleep when it started.
        let mut net = home();
        net.devices
            .push(sighting("192.168.88.6", "02:00:00:00:00:06"));
        assert!(observe(&known, &net, 1000 + LEARN_SECS - 1).is_empty());
        net.devices
            .push(sighting("192.168.88.7", "02:00:00:00:00:07"));
        let new = observe(&known, &net, 1000 + LEARN_SECS);
        assert_eq!(new, [sighting("192.168.88.7", "02:00:00:00:00:07")]);
        assert!(observe(&known, &net, 9000 + LEARN_SECS).is_empty(), "once");
    }

    #[test]
    fn a_known_device_with_a_new_address_is_not_new() {
        let known = JsonFile::memory();
        observe(&known, &home(), 0);
        let mut net = home();
        net.devices[0].ip = "192.168.88.99".into();
        assert!(observe(&known, &net, 2 * LEARN_SECS).is_empty());
        let list = known.lock();
        let moved = list.list.iter().find(|d| d.mac == "02:00:00:00:00:05");
        assert_eq!(moved.unwrap().ip, "192.168.88.99");
    }

    #[test]
    fn another_network_starts_over() {
        let known = JsonFile::memory();
        observe(&known, &home(), 0);
        let mut cafe = home();
        cafe.id = "02:00:00:00:00:99".into();
        cafe.devices.push(sighting("10.0.0.8", "02:00:00:00:00:08"));
        assert!(observe(&known, &cafe, 9 * LEARN_SECS).is_empty());
    }

    #[test]
    fn a_flood_of_made_up_devices_is_one_alert_and_bounded() {
        let known = JsonFile::memory();
        observe(&known, &home(), 0);
        let mut net = home();
        for i in 0..2000 {
            let mac = format!("02:00:00:01:{:02x}:{:02x}", i / 256, i % 256);
            net.devices.push(sighting("192.168.88.50", &mac));
        }
        let new = observe(&known, &net, 2 * LEARN_SECS);
        assert!(known.lock().list.len() <= MAX_DEVICES);
        let alert = alert(&new).unwrap();
        assert!(alert.title.ends_with("new devices on your network"));
        assert!(alert.body.lines().count() <= 6);
    }

    #[test]
    fn the_alert_says_what_is_known() {
        assert!(alert(&[]).is_none());
        // The second digit says the address was made up by the device.
        let a = alert(&[sighting("192.168.88.9", "32:00:00:00:00:01")]).unwrap();
        assert_eq!(a.title, "New device on your network");
        assert!(a.body.contains("192.168.88.9 (32:00:00:00:00:01)"));
        assert!(a.body.contains("private address"), "{}", a.body);
        assert_eq!((a.source, a.severity), ("network", Severity::Warn));
        assert_eq!(a.subject, "192.168.88.9");
        let b = alert(&[sighting("192.168.88.8", "2c:00:00:00:00:01")]).unwrap();
        assert!(!b.body.contains("private address"));
    }
}
