use crate::{ethernet, net, VlanTag};
use pnet::util::MacAddr;

pub struct BuildArgs {
    pub dst: MacAddr,
    pub src: MacAddr,
    pub vlan_tag: VlanTag,
    pub size: usize,
    pub op: u16,
    pub spa: [u8; 4],
    pub tpa: [u8; 4],
    pub tha: MacAddr,
}

pub fn build_frame(args: BuildArgs) -> Result<Vec<u8>, String> {
    const ARP_HDR: usize = 28;
    let eth_hdr = ethernet::header_len(args.vlan_tag);
    let min_frame = eth_hdr + ARP_HDR;

    if args.size < min_frame {
        return Err(format!("size must be >= {}", min_frame));
    }

    let mut frame = vec![0u8; args.size];

    ethernet::write_header(&mut frame, args.dst, args.src, args.vlan_tag, 0x0806);

    let arp = &mut frame[eth_hdr..eth_hdr + ARP_HDR];
    arp[0..2].copy_from_slice(&1u16.to_be_bytes());
    arp[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
    arp[4] = 6;
    arp[5] = 4;
    arp[6..8].copy_from_slice(&args.op.to_be_bytes());
    arp[8..14].copy_from_slice(&net::mac_bytes(args.src));
    arp[14..18].copy_from_slice(&args.spa);
    arp[18..24].copy_from_slice(&net::mac_bytes(args.tha));
    arp[24..28].copy_from_slice(&args.tpa);

    Ok(frame)
}
