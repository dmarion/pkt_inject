use pnet::util::MacAddr;
use std::io;
use std::mem::size_of;
use std::ptr;

pub fn mac_bytes(mac: MacAddr) -> [u8; 6] {
    [mac.0, mac.1, mac.2, mac.3, mac.4, mac.5]
}

pub fn fill_test_payload(buf: &mut [u8]) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i & 0xff) as u8;
    }
}

pub fn ones_complement_sum(mut sum: u32, data: &[u8]) -> u32 {
    let mut i = 0usize;
    while i + 1 < data.len() {
        let word = u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        sum = sum.wrapping_add(word);
        i += 2;
    }
    if i < data.len() {
        sum = sum.wrapping_add((data[i] as u32) << 8);
    }
    sum
}

pub fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn checksum(data: &[u8]) -> u16 {
    fold_checksum(ones_complement_sum(0, data))
}

pub fn ipv4_l4_checksum(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum = ones_complement_sum(sum, &src);
    sum = ones_complement_sum(sum, &dst);
    sum = sum.wrapping_add(proto as u32);
    sum = sum.wrapping_add(l4.len() as u32);
    sum = ones_complement_sum(sum, l4);
    fold_checksum(sum)
}

pub fn ipv6_l4_checksum(src: [u8; 16], dst: [u8; 16], proto: u8, l4: &[u8]) -> u16 {
    let mut sum = 0u32;
    let len = (l4.len() as u32).to_be_bytes();
    sum = ones_complement_sum(sum, &src);
    sum = ones_complement_sum(sum, &dst);
    sum = ones_complement_sum(sum, &len);
    sum = ones_complement_sum(sum, &[0, 0, 0, proto]);
    sum = ones_complement_sum(sum, l4);
    fold_checksum(sum)
}

fn align_up(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}

fn io_err(prefix: &str) -> String {
    format!("{prefix}: {}", io::Error::last_os_error())
}

pub struct TxRing {
    fd: i32,
    ring: *mut u8,
    ring_len: usize,
    frame_size: usize,
    data_offset: usize,
    frame_nr: usize,
    next_idx: usize,
}

impl TxRing {
    pub fn new(ifindex: i32, burst: u32, max_frame_len: usize) -> Result<Self, String> {
        unsafe {
            let proto = (libc::ETH_P_ALL as u16).to_be() as i32;
            let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto);
            if fd < 0 {
                return Err(io_err("socket(AF_PACKET) failed"));
            }

            let version: i32 = libc::tpacket_versions::TPACKET_V2 as i32;
            if libc::setsockopt(
                fd,
                libc::SOL_PACKET,
                libc::PACKET_VERSION,
                (&version as *const i32).cast(),
                size_of::<i32>() as libc::socklen_t,
            ) < 0
            {
                let _ = libc::close(fd);
                return Err(io_err("setsockopt(PACKET_VERSION) failed"));
            }

            let data_offset = libc::TPACKET2_HDRLEN - size_of::<libc::sockaddr_ll>();
            let frame_size =
                align_up(libc::TPACKET2_HDRLEN + max_frame_len, libc::TPACKET_ALIGNMENT as usize);
            let pagesz = libc::sysconf(libc::_SC_PAGESIZE);
            if pagesz <= 0 {
                let _ = libc::close(fd);
                return Err("sysconf(_SC_PAGESIZE) failed".to_string());
            }
            let page_size = pagesz as usize;
            let min_frames = burst.max(1) as usize * 2;
            let block_size = align_up(frame_size * min_frames, page_size);
            let frame_nr = block_size / frame_size;

            let req = libc::tpacket_req {
                tp_block_size: block_size as u32,
                tp_block_nr: 1,
                tp_frame_size: frame_size as u32,
                tp_frame_nr: frame_nr as u32,
            };
            if libc::setsockopt(
                fd,
                libc::SOL_PACKET,
                libc::PACKET_TX_RING,
                (&req as *const libc::tpacket_req).cast(),
                size_of::<libc::tpacket_req>() as libc::socklen_t,
            ) < 0
            {
                let _ = libc::close(fd);
                return Err(io_err("setsockopt(PACKET_TX_RING) failed"));
            }

            let ring_len = block_size;
            let ring = libc::mmap(
                ptr::null_mut(),
                ring_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            ) as *mut u8;
            if ring == libc::MAP_FAILED.cast() {
                let _ = libc::close(fd);
                return Err(io_err("mmap(PACKET_TX_RING) failed"));
            }

            let sll = libc::sockaddr_ll {
                sll_family: libc::AF_PACKET as u16,
                sll_protocol: (libc::ETH_P_ALL as u16).to_be(),
                sll_ifindex: ifindex,
                sll_hatype: 0,
                sll_pkttype: 0,
                sll_halen: 0,
                sll_addr: [0; 8],
            };
            if libc::bind(
                fd,
                (&sll as *const libc::sockaddr_ll).cast(),
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            ) < 0
            {
                let _ = libc::munmap(ring.cast(), ring_len);
                let _ = libc::close(fd);
                return Err(io_err("bind(AF_PACKET) failed"));
            }

            Ok(Self {
                fd,
                ring,
                ring_len,
                frame_size,
                data_offset,
                frame_nr,
                next_idx: 0,
            })
        }
    }

    pub fn enqueue(&mut self, frame: &[u8]) -> Result<(), String> {
        if frame.len() > self.frame_size - self.data_offset {
            return Err(format!(
                "frame too large for tx ring slot: {} > {}",
                frame.len(),
                self.frame_size - self.data_offset
            ));
        }

        unsafe {
            let mut spins = 0u32;
            loop {
                let base = self.ring.add(self.next_idx * self.frame_size);
                let hdr = &mut *(base as *mut libc::tpacket2_hdr);
                let status = ptr::read_volatile(&hdr.tp_status);
                if status == libc::TP_STATUS_AVAILABLE {
                    let data = base.add(self.data_offset);
                    ptr::copy_nonoverlapping(frame.as_ptr(), data, frame.len());
                    hdr.tp_len = frame.len() as u32;
                    hdr.tp_snaplen = frame.len() as u32;
                    ptr::write_volatile(&mut hdr.tp_status, libc::TP_STATUS_SEND_REQUEST);
                    self.next_idx += 1;
                    if self.next_idx == self.frame_nr {
                        self.next_idx = 0;
                    }
                    return Ok(());
                }

                self.flush()?;
                spins += 1;
                if spins > 10000 {
                    return Err("tx ring slot stuck busy".to_string());
                }
                libc::sched_yield();
            }
        }
    }

    pub fn flush(&mut self) -> Result<(), String> {
        unsafe {
            let rc = libc::sendto(self.fd, ptr::null(), 0, 0, ptr::null(), 0);
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EAGAIN) {
                    return Ok(());
                }
                return Err(format!("sendto(tx ring kick) failed: {err}"));
            }
        }
        Ok(())
    }
}

impl Drop for TxRing {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::munmap(self.ring.cast(), self.ring_len);
            let _ = libc::close(self.fd);
        }
    }
}
