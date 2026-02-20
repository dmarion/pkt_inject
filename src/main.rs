use clap::builder::styling::{AnsiColor, Effects, Styles};
use clap::{ColorChoice, CommandFactory, FromArgMatches, Parser};
use pnet::datalink;
use pnet::util::MacAddr;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

mod arp;
mod ethernet;
mod ipv4;
mod ipv6;
mod nd;
mod net;
mod wol;

#[derive(Clone, Copy, Debug)]
pub enum L4Proto {
    Udp,
    Tcp,
    Icmp,
    Other(u8),
}

#[derive(Clone, Copy, Debug)]
pub enum VlanTag {
    None,
    Dot1Q {
        vid: u16,
        pcp: u8,
        dei: bool,
    },
    Dot1Ad {
        outer_vid: u16,
        outer_pcp: u8,
        outer_dei: bool,
        has_inner: bool,
        inner_vid: u16,
        inner_pcp: u8,
        inner_dei: bool,
    },
}

#[derive(Clone, Copy, Debug)]
pub struct IcmpSpec {
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub icmp_id: u16,
    pub icmp_seq: u16,
}

#[derive(Clone, Copy, Debug)]
enum PortSpec {
    Fixed(u16),
    Random,
}

#[derive(Clone, Copy, Debug)]
enum PacketType {
    Ipv4,
    Ipv6,
    Arp,
    Nd,
    Wol,
}

#[derive(Debug, Parser)]
#[command(name = "pkt_inject")]
struct Args {
    #[arg(
        short = 'i',
        long = "interface",
        help_heading = "Common",
        required_unless_present = "dump_only"
    )]
    interface: Option<String>,

    #[arg(short = 'n', long = "num-pkts", default_value_t = 1, help_heading = "Common")]
    num_pkts: u64,

    #[arg(short = 'b', long = "burst", default_value_t = 64, value_parser = clap::value_parser!(u32).range(1..), help_heading = "Common")]
    burst: u32,

    #[arg(short = 's', long = "size", default_value_t = 60, help_heading = "Common")]
    size: usize,

    #[arg(long = "dump", help = "Print packets in dump2pcap-style format to stdout and send", help_heading = "Common")]
    dump: bool,

    #[arg(long = "dump-only", conflicts_with = "dump", help = "Print packets in dump2pcap-style format to stdout and do not send", help_heading = "Common")]
    dump_only: bool,

    #[arg(short = 'D', long = "dst-mac", default_value = "02:00:01:02:03:04", help_heading = "Ethernet")]
    dst_mac: String,

    #[arg(short = 'S', long = "src-mac", help_heading = "Ethernet")]
    src_mac: Option<String>,

    #[arg(long = "dot1q-vid", value_name = "VID", value_parser = clap::value_parser!(u16).range(0..=4095), help_heading = "Ethernet")]
    dot1q_vid: Option<u16>,

    #[arg(long = "dot1q-pcp", value_name = "PCP", value_parser = clap::value_parser!(u8).range(0..=7), default_value_t = 0, help_heading = "Ethernet")]
    dot1q_pcp: u8,

    #[arg(long = "dot1q-dei", value_name = "DEI", value_parser = clap::value_parser!(u8).range(0..=1), default_value_t = 0, help_heading = "Ethernet")]
    dot1q_dei: u8,

    #[arg(long = "dot1ad-vid", value_name = "VID", value_parser = clap::value_parser!(u16).range(0..=4095), help_heading = "Ethernet")]
    dot1ad_vid: Option<u16>,

    #[arg(long = "dot1ad-pcp", value_name = "PCP", value_parser = clap::value_parser!(u8).range(0..=7), default_value_t = 0, help_heading = "Ethernet")]
    dot1ad_pcp: u8,

    #[arg(long = "dot1ad-dei", value_name = "DEI", value_parser = clap::value_parser!(u8).range(0..=1), default_value_t = 0, help_heading = "Ethernet")]
    dot1ad_dei: u8,

    #[arg(
        short = 't',
        long = "type",
        default_value = "ipv4",
        value_name = "ipv4|ipv6|arp|nd|wol",
        help = "Packet type",
        help_heading = "Common"
    )]
    pkt_type: String,

    #[arg(
        long = "src-port",
        default_value = "12345",
        value_name = "PORT|random",
        help = "Source port (0..65535 or 'random')",
        help_heading = "Internet Protocol"
    )]
    src_port: String,

    #[arg(
        long = "dst-port",
        default_value = "12345",
        value_name = "PORT|random",
        help = "Destination port (0..65535 or 'random')",
        help_heading = "Internet Protocol"
    )]
    dst_port: String,

    #[arg(
        long = "protocol",
        default_value = "udp",
        value_name = "udp|tcp|icmp|NUM",
        help = "IP protocol: udp, tcp, icmp, or numeric 0..255",
        help_heading = "Internet Protocol"
    )]
    protocol: String,

    #[arg(
        long = "icmp-type",
        value_name = "TYPE|NUM",
        help = "ICMP type: common name or 0..255 (e.g. echo-request, echo-reply, nd-ns, nd-na)",
        help_heading = "ICMP"
    )]
    icmp_type: Option<String>,

    #[arg(
        long = "icmp-code",
        value_name = "NUM",
        default_value_t = 0,
        help = "ICMP code (0..255)",
        help_heading = "ICMP"
    )]
    icmp_code: u8,

    #[arg(
        long = "icmp-id",
        value_name = "NUM",
        default_value_t = 1,
        help = "ICMP identifier (0..65535)",
        help_heading = "ICMP"
    )]
    icmp_id: u16,

    #[arg(
        long = "icmp-seq",
        value_name = "NUM",
        default_value_t = 1,
        help = "ICMP sequence (0..65535)",
        help_heading = "ICMP"
    )]
    icmp_seq: u16,

    #[arg(
        long = "arp-op",
        default_value = "request",
        value_name = "request|reply|NUM",
        help = "ARP opcode",
        help_heading = "ARP"
    )]
    arp_op: String,

    #[arg(long = "arp-spa", default_value = "10.0.0.2", value_name = "IPv4", help_heading = "ARP")]
    arp_spa: String,

    #[arg(long = "arp-tpa", default_value = "10.0.0.1", value_name = "IPv4", help_heading = "ARP")]
    arp_tpa: String,

    #[arg(
        long = "arp-tha",
        default_value = "00:00:00:00:00:00",
        value_name = "MAC",
        help_heading = "ARP"
    )]
    arp_tha: String,

    #[arg(
        long = "nd-src-ipv6",
        default_value = "2001:db8::2",
        value_name = "IPv6",
        help_heading = "Neighbor Discovery"
    )]
    nd_src_ipv6: String,

    #[arg(long = "nd-dst-ipv6", default_value = "ff02::1", value_name = "IPv6", help_heading = "Neighbor Discovery")]
    nd_dst_ipv6: String,

    #[arg(
        long = "nd-target-ipv6",
        default_value = "2001:db8::1",
        value_name = "IPv6",
        help_heading = "Neighbor Discovery"
    )]
    nd_target_ipv6: String,

    #[arg(
        long = "wol-target-mac",
        value_name = "MAC",
        help_heading = "Wake-on-LAN"
    )]
    wol_target_mac: Option<String>,

    #[arg(
        long = "wol-password",
        value_name = "MAC",
        help = "Optional SecureOn password (6 bytes in MAC format)",
        help_heading = "Wake-on-LAN"
    )]
    wol_password: Option<String>,

    #[arg(long = "bad-ip4-cksum", help_heading = "Error Injection")]
    bad_ip4_cksum: bool,

    #[arg(long = "bad-l4-cksum", help_heading = "Error Injection")]
    bad_l4_cksum: bool,
}

fn parse_mac(s: &str) -> Result<MacAddr, String> {
    let mut parts = [0u8; 6];
    let fields: Vec<&str> = s.split(':').collect();
    if fields.len() != 6 {
        return Err(format!("invalid MAC '{}'", s));
    }

    for (i, f) in fields.iter().enumerate() {
        parts[i] = u8::from_str_radix(f, 16).map_err(|_| format!("invalid MAC '{}'", s))?;
    }

    Ok(MacAddr::new(
        parts[0], parts[1], parts[2], parts[3], parts[4], parts[5],
    ))
}

fn parse_ipv4(s: &str) -> Result<[u8; 4], String> {
    s.parse::<Ipv4Addr>()
        .map(|a| a.octets())
        .map_err(|_| format!("invalid IPv4 '{}'", s))
}

fn parse_ipv6(s: &str) -> Result<[u8; 16], String> {
    s.parse::<Ipv6Addr>()
        .map(|a| a.octets())
        .map_err(|_| format!("invalid IPv6 '{}'", s))
}

fn parse_arp_op(s: &str) -> Result<u16, String> {
    let s = s.trim().to_ascii_lowercase();
    if s == "request" {
        return Ok(1);
    }
    if s == "reply" {
        return Ok(2);
    }
    s.parse::<u16>()
        .map_err(|_| format!("invalid arp-op '{}': use request, reply, or 0..65535", s))
}

fn parse_protocol(s: &str) -> Result<L4Proto, String> {
    let s = s.trim().to_ascii_lowercase();
    if s == "udp" {
        return Ok(L4Proto::Udp);
    }
    if s == "tcp" {
        return Ok(L4Proto::Tcp);
    }
    if s == "icmp" {
        return Ok(L4Proto::Icmp);
    }
    let n = s
        .parse::<u16>()
        .map_err(|_| format!("invalid protocol '{}': use udp, tcp, or 0..255", s))?;
    if n > 255 {
        return Err(format!("invalid protocol '{}': must be 0..255", n));
    }
    if n as u8 == 17 {
        return Ok(L4Proto::Udp);
    }
    if n as u8 == 6 {
        return Ok(L4Proto::Tcp);
    }
    if n as u8 == 1 || n as u8 == 58 {
        return Ok(L4Proto::Icmp);
    }
    Ok(L4Proto::Other(n as u8))
}

fn parse_pkt_type(s: &str) -> Result<PacketType, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "ipv4" => Ok(PacketType::Ipv4),
        "ipv6" => Ok(PacketType::Ipv6),
        "arp" => Ok(PacketType::Arp),
        "nd" => Ok(PacketType::Nd),
        "wol" | "wake-on-lan" => Ok(PacketType::Wol),
        _ => Err(format!(
            "invalid type '{}': use ipv4, ipv6, arp, nd, or wol",
            s
        )),
    }
}

fn parse_icmp_type(value: Option<&str>, pkt_type: PacketType) -> Result<u8, String> {
    let default_type = match pkt_type {
        PacketType::Ipv4 => 8,
        PacketType::Ipv6 => 128,
        PacketType::Arp => 8,
        PacketType::Nd => 135,
        PacketType::Wol => 8,
    };

    let Some(v) = value else {
        return Ok(default_type);
    };

    let n = v.trim().to_ascii_lowercase().replace('_', "-");
    let ty = match n.as_str() {
        "echo-request" | "ping" => default_type,
        "echo-reply" => match pkt_type {
            PacketType::Ipv4 => 0,
            PacketType::Ipv6 | PacketType::Nd => 129,
            PacketType::Arp | PacketType::Wol => 0,
        },
        "dst-unreach" | "destination-unreachable" => match pkt_type {
            PacketType::Ipv4 => 3,
            PacketType::Ipv6 | PacketType::Nd => 1,
            PacketType::Arp | PacketType::Wol => 3,
        },
        "time-exceeded" => match pkt_type {
            PacketType::Ipv4 => 11,
            PacketType::Ipv6 | PacketType::Nd => 3,
            PacketType::Arp | PacketType::Wol => 11,
        },
        "param-problem" | "parameter-problem" => match pkt_type {
            PacketType::Ipv4 => 12,
            PacketType::Ipv6 | PacketType::Nd => 4,
            PacketType::Arp | PacketType::Wol => 12,
        },
        "redirect" => match pkt_type {
            PacketType::Ipv4 => 5,
            PacketType::Ipv6 | PacketType::Nd => 137,
            PacketType::Arp | PacketType::Wol => 5,
        },
        "router-solicit" | "rs" => 133,
        "router-advert" | "ra" => 134,
        "nd-ns" | "neighbor-solicit" | "ns" => 135,
        "nd-na" | "neighbor-advert" | "na" => 136,
        _ => {
            let parsed = n.parse::<u16>().map_err(|_| {
                format!(
                    "invalid icmp-type '{}': use name (echo-request, echo-reply, nd-ns, nd-na, ... ) or 0..255",
                    v
                )
            })?;
            if parsed > 255 {
                return Err(format!("invalid icmp-type '{}': must be 0..255", v));
            }
            parsed as u8
        }
    };

    Ok(ty)
}

fn parse_port_spec(name: &str, s: &str) -> Result<PortSpec, String> {
    let s = s.trim().to_ascii_lowercase();
    if s == "random" {
        return Ok(PortSpec::Random);
    }

    let port = s
        .parse::<u16>()
        .map_err(|_| format!("invalid {} '{}': use 0..65535 or 'random'", name, s))?;
    Ok(PortSpec::Fixed(port))
}

fn random_seed() -> u64 {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    t ^ (std::process::id() as u64)
}

fn random_u16(state: &mut u64) -> u16 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    (*state & 0xffff) as u16
}

fn resolve_port(spec: PortSpec, state: &mut u64) -> u16 {
    match spec {
        PortSpec::Fixed(v) => v,
        PortSpec::Random => random_u16(state),
    }
}

fn print_dump2pcap(packet: &[u8]) {
    let mut off = 0usize;
    while off < packet.len() {
        let chunk_len = usize::min(16, packet.len() - off);
        let chunk = &packet[off..off + chunk_len];

        print!("{:05x}: ", off);
        for i in 0..16 {
            if i < chunk_len {
                print!("{:02x}", chunk[i]);
            } else {
                print!("  ");
            }
            if i != 15 {
                print!(" ");
            }
        }
        print!(" [");
        for b in chunk {
            let c = if (0x20..=0x7e).contains(b) {
                *b as char
            } else {
                '.'
            };
            print!("{}", c);
        }
        println!("]");
        off += chunk_len;
    }
}

fn clap_styles() -> Styles {
    Styles::styled()
        .header(AnsiColor::Green.on_default() | Effects::BOLD)
        .usage(AnsiColor::Green.on_default() | Effects::BOLD)
        .literal(AnsiColor::Cyan.on_default() | Effects::BOLD)
        .placeholder(AnsiColor::Cyan.on_default())
        .error(AnsiColor::Red.on_default() | Effects::BOLD)
        .valid(AnsiColor::Green.on_default() | Effects::BOLD)
        .invalid(AnsiColor::Yellow.on_default() | Effects::BOLD)
}

fn main() -> Result<(), String> {
    let matches = Args::command()
        .styles(clap_styles())
        .color(ColorChoice::Always)
        .get_matches();
    let args = Args::from_arg_matches(&matches).map_err(|e| e.to_string())?;
    let dst = parse_mac(&args.dst_mac)?;
    let pkt_type = parse_pkt_type(&args.pkt_type)?;

    let iface = match args.interface.as_deref() {
        Some(interface) => {
            let interfaces = datalink::interfaces();
            Some(
                interfaces
                    .into_iter()
                    .find(|i| i.name == interface)
                    .ok_or_else(|| format!("interface '{}' not found", interface))?,
            )
        }
        None => None,
    };
    let src = match args.src_mac {
        Some(s) => parse_mac(&s)?,
        None => match iface.as_ref() {
            Some(iface) => iface
                .mac
                .ok_or_else(|| format!("interface '{}' has no MAC address", iface.name))?,
            None => return Err("--src-mac is required with --dump-only and no --interface".to_string()),
        },
    };
    if args.dot1q_vid.is_none() && (args.dot1q_pcp != 0 || args.dot1q_dei != 0) {
        return Err("use --dot1q-pcp/--dot1q-dei only with --dot1q-vid".to_string());
    }
    if args.dot1ad_vid.is_none() && (args.dot1ad_pcp != 0 || args.dot1ad_dei != 0) {
        return Err("use --dot1ad-pcp/--dot1ad-dei only with --dot1ad-vid".to_string());
    }
    let vlan_tag = if let Some(outer_vid) = args.dot1ad_vid {
        VlanTag::Dot1Ad {
            outer_vid,
            outer_pcp: args.dot1ad_pcp,
            outer_dei: args.dot1ad_dei == 1,
            has_inner: args.dot1q_vid.is_some(),
            inner_vid: args.dot1q_vid.unwrap_or(0),
            inner_pcp: args.dot1q_pcp,
            inner_dei: args.dot1q_dei == 1,
        }
    } else if let Some(vid) = args.dot1q_vid {
        VlanTag::Dot1Q {
            vid,
            pcp: args.dot1q_pcp,
            dei: args.dot1q_dei == 1,
        }
    } else {
        VlanTag::None
    };

    let mut tx = if args.dump_only {
        None
    } else {
        let iface = iface
            .as_ref()
            .ok_or_else(|| "--interface is required unless --dump-only is used".to_string())?;
        Some(net::TxRing::new(iface.index as i32, args.burst, 16384)?)
    };

    let mut rand_state = random_seed();
    let proto = parse_protocol(&args.protocol)?;
    let icmp = IcmpSpec {
        icmp_type: parse_icmp_type(args.icmp_type.as_deref(), pkt_type)?,
        icmp_code: args.icmp_code,
        icmp_id: args.icmp_id,
        icmp_seq: args.icmp_seq,
    };
    let src_port_spec = parse_port_spec("src-port", &args.src_port)?;
    let dst_port_spec = parse_port_spec("dst-port", &args.dst_port)?;

    let arp_op = parse_arp_op(&args.arp_op)?;
    let arp_spa = parse_ipv4(&args.arp_spa)?;
    let arp_tpa = parse_ipv4(&args.arp_tpa)?;
    let arp_tha = parse_mac(&args.arp_tha)?;

    let nd_src_ipv6 = parse_ipv6(&args.nd_src_ipv6)?;
    let nd_dst_ipv6 = parse_ipv6(&args.nd_dst_ipv6)?;
    let nd_target_ipv6 = parse_ipv6(&args.nd_target_ipv6)?;

    let wol_target = match args.wol_target_mac.as_deref() {
        Some(s) => parse_mac(s)?,
        None => dst,
    };
    let wol_password = match args.wol_password.as_deref() {
        Some(s) => Some(parse_mac(s)?),
        None => None,
    };

    let mut remaining = args.num_pkts;
    while remaining > 0 {
        let burst = remaining.min(args.burst as u64);
        for _ in 0..burst {
            let src_port = resolve_port(src_port_spec, &mut rand_state);
            let dst_port = resolve_port(dst_port_spec, &mut rand_state);

            let frame = match pkt_type {
                PacketType::Ipv4 => ipv4::build_frame(ipv4::BuildArgs {
                    dst,
                    src,
                    vlan_tag,
                    size: args.size,
                    src_port,
                    dst_port,
                    protocol: proto,
                    icmp,
                    bad_ip4_cksum: args.bad_ip4_cksum,
                    bad_l4_cksum: args.bad_l4_cksum,
                })?,
                PacketType::Ipv6 => ipv6::build_frame(ipv6::BuildArgs {
                    dst,
                    src,
                    vlan_tag,
                    size: args.size,
                    src_port,
                    dst_port,
                    protocol: proto,
                    icmp,
                    bad_l4_cksum: args.bad_l4_cksum,
                })?,
                PacketType::Arp => arp::build_frame(arp::BuildArgs {
                    dst,
                    src,
                    vlan_tag,
                    size: args.size,
                    op: arp_op,
                    spa: arp_spa,
                    tpa: arp_tpa,
                    tha: arp_tha,
                })?,
                PacketType::Nd => nd::build_frame(nd::BuildArgs {
                    dst,
                    src,
                    vlan_tag,
                    size: args.size,
                    src_ipv6: nd_src_ipv6,
                    dst_ipv6: nd_dst_ipv6,
                    target_ipv6: nd_target_ipv6,
                    bad_l4_cksum: args.bad_l4_cksum,
                })?,
                PacketType::Wol => wol::build_frame(wol::BuildArgs {
                    dst,
                    src,
                    vlan_tag,
                    spec: wol::WolSpec {
                        target: wol_target,
                        password: wol_password,
                    },
                })?,
            };

            if args.dump || args.dump_only {
                print_dump2pcap(&frame);
            }
            if args.dump_only {
                continue;
            }

            tx.as_mut()
                .expect("tx ring")
                .enqueue(&frame)
                .map_err(|e| format!("send error: {e}"))?;
        }
        if !args.dump_only {
            tx.as_mut()
                .expect("tx ring")
                .flush()
                .map_err(|e| format!("flush error: {e}"))?;
        }
        remaining -= burst;
    }

    Ok(())
}
