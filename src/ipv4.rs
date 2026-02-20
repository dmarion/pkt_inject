use crate::{ethernet, net, IcmpSpec, L4Proto, VlanTag};
use pnet::util::MacAddr;

pub struct BuildArgs {
    pub dst: MacAddr,
    pub src: MacAddr,
    pub vlan_tag: VlanTag,
    pub size: usize,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: L4Proto,
    pub icmp: IcmpSpec,
    pub bad_ip4_cksum: bool,
    pub bad_l4_cksum: bool,
}

fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0usize;
    while i < hdr.len() {
        if i == 10 {
            i += 2;
            continue;
        }
        let word = u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
        sum = sum.wrapping_add(word);
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn build_frame(args: BuildArgs) -> Result<Vec<u8>, String> {
    const IPV4_HDR: usize = 20;
    const UDP_HDR: usize = 8;
    const TCP_HDR: usize = 20;
    const ICMP_HDR: usize = 8;

    let eth_hdr = ethernet::header_len(args.vlan_tag);
    let l4_hdr = match args.protocol {
        L4Proto::Udp => UDP_HDR,
        L4Proto::Tcp => TCP_HDR,
        L4Proto::Icmp => ICMP_HDR,
        L4Proto::Other(_) => 0,
    };
    let min_frame = eth_hdr + IPV4_HDR + l4_hdr;

    if args.size < min_frame {
        return Err(format!("size must be >= {}", min_frame));
    }

    let ip_total_len = (args.size - eth_hdr) as u16;
    if ip_total_len < (IPV4_HDR + l4_hdr) as u16 {
        return Err("invalid size for selected L4 protocol".to_string());
    }

    let l4_len = ip_total_len - IPV4_HDR as u16;
    let payload_len = l4_len as usize - l4_hdr;
    let ip_proto = match args.protocol {
        L4Proto::Udp => 17,
        L4Proto::Tcp => 6,
        L4Proto::Icmp => 1,
        L4Proto::Other(v) => v,
    };

    let mut frame = vec![0u8; args.size];

    ethernet::write_header(&mut frame, args.dst, args.src, args.vlan_tag, 0x0800);

    let ip = &mut frame[eth_hdr..eth_hdr + IPV4_HDR];
    let ip_src = [10u8, 0, 0, 2];
    let ip_dst = [10u8, 0, 0, 1];
    ip[0] = 0x45;
    ip[1] = 0;
    ip[2..4].copy_from_slice(&ip_total_len.to_be_bytes());
    ip[4..6].copy_from_slice(&0u16.to_be_bytes());
    ip[6..8].copy_from_slice(&0u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = ip_proto;
    ip[10..12].copy_from_slice(&0u16.to_be_bytes());
    ip[12..16].copy_from_slice(&ip_src);
    ip[16..20].copy_from_slice(&ip_dst);
    let csum = if args.bad_ip4_cksum {
        0x1234
    } else {
        ipv4_header_checksum(ip)
    };
    ip[10..12].copy_from_slice(&csum.to_be_bytes());

    let l4_off = eth_hdr + IPV4_HDR;
    match args.protocol {
        L4Proto::Udp => {
            let udp = &mut frame[l4_off..l4_off + UDP_HDR];
            udp[0..2].copy_from_slice(&args.src_port.to_be_bytes());
            udp[2..4].copy_from_slice(&args.dst_port.to_be_bytes());
            udp[4..6].copy_from_slice(&l4_len.to_be_bytes());
            udp[6..8].copy_from_slice(&0u16.to_be_bytes());
        }
        L4Proto::Tcp => {
            let tcp = &mut frame[l4_off..l4_off + TCP_HDR];
            tcp[0..2].copy_from_slice(&args.src_port.to_be_bytes());
            tcp[2..4].copy_from_slice(&args.dst_port.to_be_bytes());
            tcp[4..8].copy_from_slice(&1u32.to_be_bytes());
            tcp[8..12].copy_from_slice(&0u32.to_be_bytes());
            tcp[12] = 5 << 4;
            tcp[13] = 0x02;
            tcp[14..16].copy_from_slice(&64240u16.to_be_bytes());
            tcp[16..18].copy_from_slice(&0u16.to_be_bytes());
            tcp[18..20].copy_from_slice(&0u16.to_be_bytes());
        }
        L4Proto::Icmp => {
            let icmp = &mut frame[l4_off..l4_off + ICMP_HDR];
            icmp[0] = args.icmp.icmp_type;
            icmp[1] = args.icmp.icmp_code;
            icmp[2..4].copy_from_slice(&0u16.to_be_bytes());
            icmp[4..6].copy_from_slice(&args.icmp.icmp_id.to_be_bytes());
            icmp[6..8].copy_from_slice(&args.icmp.icmp_seq.to_be_bytes());
        }
        L4Proto::Other(_) => {}
    }

    let payload = &mut frame[l4_off + l4_hdr..l4_off + l4_hdr + payload_len];
    net::fill_test_payload(payload);

    match args.protocol {
        L4Proto::Udp => {
            let l4 = &mut frame[l4_off..l4_off + l4_len as usize];
            let mut csum = net::ipv4_l4_checksum(ip_src, ip_dst, 17, l4);
            if csum == 0 {
                csum = 0xffff;
            }
            if args.bad_l4_cksum {
                csum = 0x1234;
            }
            l4[6..8].copy_from_slice(&csum.to_be_bytes());
        }
        L4Proto::Tcp => {
            let l4 = &mut frame[l4_off..l4_off + l4_len as usize];
            let mut csum = net::ipv4_l4_checksum(ip_src, ip_dst, 6, l4);
            if args.bad_l4_cksum {
                csum = 0x1234;
            }
            l4[16..18].copy_from_slice(&csum.to_be_bytes());
        }
        L4Proto::Icmp => {
            let l4 = &mut frame[l4_off..l4_off + l4_len as usize];
            let mut csum = net::checksum(l4);
            if args.bad_l4_cksum {
                csum = 0x1234;
            }
            l4[2..4].copy_from_slice(&csum.to_be_bytes());
        }
        L4Proto::Other(_) => {}
    }

    Ok(frame)
}
