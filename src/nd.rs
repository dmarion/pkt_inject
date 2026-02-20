use crate::{ethernet, net, VlanTag};
use pnet::util::MacAddr;

pub struct BuildArgs {
    pub dst: MacAddr,
    pub src: MacAddr,
    pub vlan_tag: VlanTag,
    pub size: usize,
    pub src_ipv6: [u8; 16],
    pub dst_ipv6: [u8; 16],
    pub target_ipv6: [u8; 16],
    pub bad_l4_cksum: bool,
}

pub fn build_frame(args: BuildArgs) -> Result<Vec<u8>, String> {
    const IPV6_HDR: usize = 40;
    const ND_NS_HDR: usize = 24;
    const ND_OPT_SLLA: usize = 8;
    let eth_hdr = ethernet::header_len(args.vlan_tag);
    let min_frame = eth_hdr + IPV6_HDR + ND_NS_HDR + ND_OPT_SLLA;

    if args.size < min_frame {
        return Err(format!("size must be >= {}", min_frame));
    }

    let payload_len = args.size - eth_hdr - IPV6_HDR;
    let mut frame = vec![0u8; args.size];

    ethernet::write_header(&mut frame, args.dst, args.src, args.vlan_tag, 0x86dd);

    let ip = &mut frame[eth_hdr..eth_hdr + IPV6_HDR];
    ip[0] = 0x60;
    ip[1] = 0;
    ip[2] = 0;
    ip[3] = 0;
    ip[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    ip[6] = 58;
    ip[7] = 255;
    ip[8..24].copy_from_slice(&args.src_ipv6);
    ip[24..40].copy_from_slice(&args.dst_ipv6);

    let icmp_off = eth_hdr + IPV6_HDR;
    let icmp = &mut frame[icmp_off..icmp_off + payload_len];

    icmp[0] = 135;
    icmp[1] = 0;
    icmp[2..4].copy_from_slice(&0u16.to_be_bytes());
    icmp[4..8].copy_from_slice(&0u32.to_be_bytes());
    icmp[8..24].copy_from_slice(&args.target_ipv6);

    icmp[24] = 1;
    icmp[25] = 1;
    icmp[26..32].copy_from_slice(&net::mac_bytes(args.src));

    net::fill_test_payload(&mut icmp[32..]);

    let mut csum = net::ipv6_l4_checksum(args.src_ipv6, args.dst_ipv6, 58, icmp);
    if args.bad_l4_cksum {
        csum = 0x1234;
    }
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());

    Ok(frame)
}
