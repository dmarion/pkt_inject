use crate::{ethernet, net, VlanTag};
use pnet::util::MacAddr;

pub struct WolSpec {
    pub target: MacAddr,
    pub password: Option<MacAddr>,
}

pub struct BuildArgs {
    pub dst: MacAddr,
    pub src: MacAddr,
    pub vlan_tag: VlanTag,
    pub spec: WolSpec,
}

pub fn build_frame(args: BuildArgs) -> Result<Vec<u8>, String> {
    const MAGIC_CORE: usize = 6 + 16 * 6;

    let payload_len = match args.spec.password {
        Some(_) => MAGIC_CORE + 6,
        None => MAGIC_CORE,
    };
    let eth_hdr = ethernet::header_len(args.vlan_tag);
    let frame_len = eth_hdr + payload_len;
    let mut frame = vec![0u8; frame_len];

    ethernet::write_header(&mut frame, args.dst, args.src, args.vlan_tag, 0x0842);

    let p = &mut frame[eth_hdr..eth_hdr + payload_len];
    p[0..6].fill(0xff);

    for i in 0..16 {
        let off = 6 + i * 6;
        p[off..off + 6].copy_from_slice(&net::mac_bytes(args.spec.target));
    }

    if let Some(pass) = args.spec.password {
        let off = 6 + 16 * 6;
        p[off..off + 6].copy_from_slice(&net::mac_bytes(pass));
    }

    Ok(frame)
}
