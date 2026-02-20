use crate::VlanTag;
use pnet::util::MacAddr;

fn vlan_tci(vid: u16, pcp: u8, dei: bool) -> u16 {
    ((pcp as u16) << 13) | ((dei as u16) << 12) | (vid & 0x0fffu16)
}

pub fn header_len(vlan_tag: VlanTag) -> usize {
    14 + match vlan_tag {
        VlanTag::None => 0,
        VlanTag::Dot1Q { .. } => 4,
        VlanTag::Dot1Ad { has_inner, .. } => {
            if has_inner {
                8
            } else {
                4
            }
        }
    }
}

pub fn write_header(frame: &mut [u8], dst: MacAddr, src: MacAddr, vlan_tag: VlanTag, ether_type: u16) {
    frame[0..6].copy_from_slice(&[dst.0, dst.1, dst.2, dst.3, dst.4, dst.5]);
    frame[6..12].copy_from_slice(&[src.0, src.1, src.2, src.3, src.4, src.5]);

    match vlan_tag {
        VlanTag::None => frame[12..14].copy_from_slice(&ether_type.to_be_bytes()),
        VlanTag::Dot1Q { vid, pcp, dei } => {
            let tci = vlan_tci(vid, pcp, dei);
            frame[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
            frame[14..16].copy_from_slice(&tci.to_be_bytes());
            frame[16..18].copy_from_slice(&ether_type.to_be_bytes());
        }
        VlanTag::Dot1Ad {
            outer_vid,
            outer_pcp,
            outer_dei,
            has_inner,
            inner_vid,
            inner_pcp,
            inner_dei,
        } => {
            let outer_tci = vlan_tci(outer_vid, outer_pcp, outer_dei);
            frame[12..14].copy_from_slice(&0x88a8u16.to_be_bytes());
            frame[14..16].copy_from_slice(&outer_tci.to_be_bytes());
            if has_inner {
                let inner_tci = vlan_tci(inner_vid, inner_pcp, inner_dei);
                frame[16..18].copy_from_slice(&0x8100u16.to_be_bytes());
                frame[18..20].copy_from_slice(&inner_tci.to_be_bytes());
                frame[20..22].copy_from_slice(&ether_type.to_be_bytes());
            } else {
                frame[16..18].copy_from_slice(&ether_type.to_be_bytes());
            }
        }
    }
}
