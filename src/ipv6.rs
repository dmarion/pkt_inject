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
    pub bad_l4_cksum: bool,
}

pub fn build_frame(args: BuildArgs) -> Result<Vec<u8>, String> {
    const IPV6_HDR: usize = 40;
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
    let min_frame = eth_hdr + IPV6_HDR + l4_hdr;

    if args.size < min_frame {
        return Err(format!("size must be >= {}", min_frame));
    }

    let payload_len = args.size - eth_hdr - IPV6_HDR;
    if payload_len < l4_hdr {
        return Err("invalid size for selected L4 protocol".to_string());
    }

    let ip_proto = match args.protocol {
        L4Proto::Udp => 17,
        L4Proto::Tcp => 6,
        L4Proto::Icmp => 58,
        L4Proto::Other(v) => v,
    };

    let mut frame = vec![0u8; args.size];

    ethernet::write_header(&mut frame, args.dst, args.src, args.vlan_tag, 0x86dd);

    let ip = &mut frame[eth_hdr..eth_hdr + IPV6_HDR];
    let ip_src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let ip_dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    ip[0] = 0x60;
    ip[1] = 0;
    ip[2] = 0;
    ip[3] = 0;
    ip[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    ip[6] = ip_proto;
    ip[7] = 64;
    ip[8..24].copy_from_slice(&ip_src);
    ip[24..40].copy_from_slice(&ip_dst);

    let l4_off = eth_hdr + IPV6_HDR;
    match args.protocol {
        L4Proto::Udp => {
            let udp = &mut frame[l4_off..l4_off + UDP_HDR];
            udp[0..2].copy_from_slice(&args.src_port.to_be_bytes());
            udp[2..4].copy_from_slice(&args.dst_port.to_be_bytes());
            udp[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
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

    let payload = &mut frame[l4_off + l4_hdr..eth_hdr + IPV6_HDR + payload_len];
    net::fill_test_payload(payload);

    match args.protocol {
        L4Proto::Udp => {
            let l4 = &mut frame[l4_off..eth_hdr + IPV6_HDR + payload_len];
            let mut csum = net::ipv6_l4_checksum(ip_src, ip_dst, 17, l4);
            if csum == 0 {
                csum = 0xffff;
            }
            if args.bad_l4_cksum {
                csum = 0x1234;
            }
            l4[6..8].copy_from_slice(&csum.to_be_bytes());
        }
        L4Proto::Tcp => {
            let l4 = &mut frame[l4_off..eth_hdr + IPV6_HDR + payload_len];
            let mut csum = net::ipv6_l4_checksum(ip_src, ip_dst, 6, l4);
            if args.bad_l4_cksum {
                csum = 0x1234;
            }
            l4[16..18].copy_from_slice(&csum.to_be_bytes());
        }
        L4Proto::Icmp => {
            let l4 = &mut frame[l4_off..eth_hdr + IPV6_HDR + payload_len];
            let mut csum = net::ipv6_l4_checksum(ip_src, ip_dst, 58, l4);
            if args.bad_l4_cksum {
                csum = 0x1234;
            }
            l4[2..4].copy_from_slice(&csum.to_be_bytes());
        }
        L4Proto::Other(_) => {}
    }

    Ok(frame)
}
